package ma.antifraud.transaction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import ma.antifraud.transaction.review.InvalidReviewEventException;
import ma.antifraud.transaction.review.ReviewCompleted;
import ma.antifraud.transaction.review.ReviewCompletionService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Starts the real transaction service against a real PostgreSQL (Testcontainers). The auth, customer and risk
 * services are replaced by one small local HTTP server, so the whole path is exercised: JWT checks, role rules,
 * validation, idempotency, persistence, review completion and the read queries. RabbitMQ is not needed.
 * Every test uses its own transaction ids. Skipped automatically when Docker is not available.
 */
@Testcontainers(disabledWithoutDocker = true)
class TransactionApiIntegrationTest {
    @Container
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final AtomicInteger riskCalls = new AtomicInteger();
    private static final AtomicBoolean riskDown = new AtomicBoolean();
    private static HttpServer backend;
    private static ExecutorService backendThreads;
    private static ConfigurableApplicationContext context;
    private static KeyPair signingKey;
    private static Path keyDirectory;
    private static String baseUrl;

    @BeforeAll
    static void start() throws Exception {
        startFakeBackend();
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        signingKey = generator.generateKeyPair();
        keyDirectory = Files.createTempDirectory("transaction-test-keys");
        Files.writeString(keyDirectory.resolve("k1.pem"), "-----BEGIN PUBLIC KEY-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(signingKey.getPublic().getEncoded())
            + "\n-----END PUBLIC KEY-----\n");

        String fake = "http://127.0.0.1:" + backend.getAddress().getPort();
        context = new SpringApplicationBuilder(TransactionApplication.class).run(
            "--server.port=0", "--server.address=127.0.0.1",
            "--spring.datasource.url=" + postgres.getJdbcUrl(),
            "--spring.datasource.username=" + postgres.getUsername(),
            "--spring.datasource.password=" + postgres.getPassword(),
            "--spring.security.user.password=test-only-unused",
            "--auth.jwt.public-keys-dir=" + keyDirectory,
            "--transaction.auth-token-url=" + fake + "/token",
            "--transaction.customer-url=" + fake + "/customers",
            "--transaction.risk-url=" + fake + "/risk",
            "--transaction.client-secret=test-only-secret",
            "--transaction.review.enabled=false",
            "--logging.level.root=WARN", "--spring.main.banner-mode=off");
        baseUrl = "http://127.0.0.1:" + context.getEnvironment().getProperty("local.server.port");
    }

    @AfterAll
    static void stop() throws Exception {
        if (context != null) context.close();
        if (backend != null) backend.stop(0);
        if (backendThreads != null) backendThreads.shutdownNow();
        if (keyDirectory != null) {
            try (var files = Files.list(keyDirectory)) { for (Path p : files.toList()) Files.deleteIfExists(p); }
            Files.deleteIfExists(keyDirectory);
        }
    }

    // ---------- fake auth / customer / risk services ----------

    private static void startFakeBackend() throws IOException {
        backend = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        backend.createContext("/token", exchange -> respond(exchange, 200,
            "{\"accessToken\":\"service-token\",\"tokenType\":\"Bearer\",\"expiresIn\":300}"));
        backend.createContext("/customers", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String id = path.substring(path.lastIndexOf('/') + 1);
            switch (id) {
                case "C-404" -> respond(exchange, 404, "{}");
                case "C-503" -> respond(exchange, 503, "{}");
                default -> respond(exchange, 200, "{\"customerId\":\"" + id + "\"}");
            }
        });
        backend.createContext("/risk", exchange -> {
            riskCalls.incrementAndGet();
            String transaction = JSON.readTree(exchange.getRequestBody().readAllBytes()).path("transactionId").stringValue();
            if (riskDown.get()) {
                respond(exchange, 503, "{}");
            } else if (transaction.startsWith("TX-BAD")) {
                respond(exchange, 200, approve("SOMEONE-ELSE"));
            } else if (transaction.startsWith("TX-REV")) {
                respond(exchange, 200, "{\"transactionId\":\"" + transaction + "\",\"decision\":\"REVIEW\","
                    + "\"fraudProbability\":0.5,\"uncertainty\":0.4,\"modelVersion\":\"m-1\",\"reason\":\"HIGH_UNCERTAINTY\"}");
            } else {
                respond(exchange, 200, approve(transaction));
            }
        });
        backendThreads = Executors.newCachedThreadPool();
        backend.setExecutor(backendThreads);
        backend.start();
    }

    private static String approve(String transaction) {
        return "{\"transactionId\":\"" + transaction + "\",\"decision\":\"APPROVE\",\"fraudProbability\":0.02,"
            + "\"uncertainty\":0.1,\"modelVersion\":\"m-1\",\"reason\":\"LOW_RISK\"}";
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var out = exchange.getResponseBody()) { out.write(bytes); }
    }

    // ---------- helpers ----------

    private static String token(String role) throws Exception {
        return token(role, signingKey, "fraud-platform", new Date(System.currentTimeMillis() + 300_000));
    }

    private static String token(String role, KeyPair key, String audience, Date expires) throws Exception {
        var claims = new JWTClaimsSet.Builder().issuer("fraud-auth").subject("1").audience(audience)
            .claim("role", role).issueTime(new Date()).expirationTime(expires).build();
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims);
        jwt.sign(new RSASSASigner((RSAPrivateKey) key.getPrivate()));
        return jwt.serialize();
    }

    private static String bearer(String role) throws Exception { return "Bearer " + token(role); }

    private static HttpResponse<String> send(String method, String path, String authorization, String idempotencyKey,
            String body) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(baseUrl + path)).header("Content-Type", "application/json");
        if (authorization != null) builder.header("Authorization", authorization);
        if (idempotencyKey != null) builder.header("Idempotency-Key", idempotencyKey);
        builder.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> evaluate(String authorization, String key, String body) throws Exception {
        return send("POST", "/api/v1/transactions/evaluate", authorization, key, body);
    }

    private static HttpResponse<String> get(String path, String authorization) throws Exception {
        return send("GET", path, authorization, null, null);
    }

    private static String body(String transaction, String customer, String amount) {
        return """
            {"transactionId":"%s","customerId":"%s","amount":%s,"currency":"MAD",
             "timestamp":"2026-12-01T10:00:00Z","features":{"V1":-1.0,"V2":0.5}}""".formatted(transaction, customer, amount);
    }

    private static JsonNode json(HttpResponse<String> response) { return JSON.readTree(response.body()); }

    private static ReviewCompleted review(UUID event, String transaction, long caseId, String decision) {
        return new ReviewCompleted(event, transaction, caseId, decision, Instant.parse("2026-12-02T10:00:00Z"), "trace-review");
    }

    // ---------- authentication ----------

    @Test
    void answers401WithAJsonBodyWhenThereIsNoToken() throws Exception {
        var response = evaluate(null, "key-anon", body("TX-ANON-1", "C-1", "10"));
        assertEquals(401, response.statusCode());
        assertEquals("Bearer", response.headers().firstValue("WWW-Authenticate").orElse(null));
        assertEquals("UNAUTHORIZED", json(response).path("error").stringValue());
        assertEquals(401, get("/api/v1/transactions", null).statusCode());
        assertEquals(404, get("/api/v1/transactions/TX-ANON-1", bearer("ADMIN")).statusCode(), "nothing was stored");
    }

    @Test
    void rejectsForgedExpiredAndMisaddressedTokens() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var attacker = generator.generateKeyPair();
        var future = new Date(System.currentTimeMillis() + 300_000);
        var bad = new String[] {
            token("SYSTEM", attacker, "fraud-platform", future),
            token("SYSTEM", signingKey, "fraud-platform", new Date(System.currentTimeMillis() - 3_600_000)),
            token("SYSTEM", signingKey, "another-platform", future),
            token("GUEST", signingKey, "fraud-platform", future),
            new PlainJWT(new JWTClaimsSet.Builder().issuer("fraud-auth").subject("1").audience("fraud-platform")
                .claim("role", "SYSTEM").expirationTime(future).build()).serialize(),
            "not.a.token"};
        for (String token : bad) {
            var response = evaluate("Bearer " + token, "key-forged", body("TX-FORGED-1", "C-1", "10"));
            assertEquals(401, response.statusCode(), token);
        }
        assertEquals(404, get("/api/v1/transactions/TX-FORGED-1", bearer("ADMIN")).statusCode());
    }

    // ---------- authorisation ----------

    @Test
    void onlyTheSystemRoleMayEvaluateAndOnlyAnalystsAndAdminsMayRead() throws Exception {
        for (String role : new String[] {"ANALYST", "ADMIN", "SERVICE"}) {
            assertEquals(403, evaluate(bearer(role), "key-role-" + role, body("TX-ROLE-" + role, "C-1", "10")).statusCode(), role);
        }
        for (String role : new String[] {"SYSTEM", "SERVICE"}) {
            assertEquals(403, get("/api/v1/transactions", bearer(role)).statusCode(), role);
            assertEquals(403, get("/api/v1/transactions/TX-1", bearer(role)).statusCode(), role);
        }
        for (String role : new String[] {"ANALYST", "ADMIN"}) {
            assertEquals(200, get("/api/v1/transactions", bearer(role)).statusCode(), role);
        }
        var forbidden = evaluate(bearer("ANALYST"), "key-role-x", body("TX-ROLE-X", "C-1", "10"));
        assertEquals("FORBIDDEN", json(forbidden).path("error").stringValue());
    }

    @Test
    void everythingElseIsDenied() throws Exception {
        assertEquals(403, get("/api/v1/other", bearer("ADMIN")).statusCode());
        assertEquals(403, send("DELETE", "/api/v1/transactions/TX-1", bearer("ADMIN"), null, null).statusCode());
        assertEquals(403, send("PUT", "/api/v1/transactions/evaluate", bearer("SYSTEM"), "k", body("TX-X", "C-1", "1")).statusCode());
        assertEquals(403, get("/actuator/env", bearer("ADMIN")).statusCode());
        int anonymous = get("/actuator/env", null).statusCode();
        assertTrue(anonymous == 401 || anonymous == 403, "anonymous status " + anonymous);
    }

    @Test
    void healthAndMetricsArePublicAndDoNotShowDetails() throws Exception {
        var health = get("/actuator/health", null);
        assertEquals(200, health.statusCode());
        assertEquals("UP", json(health).path("status").stringValue());
        assertFalse(health.body().contains("jdbc"), "health must not reveal infrastructure details");
        assertEquals(200, get("/actuator/prometheus", null).statusCode());
    }

    // ---------- evaluation ----------

    @Test
    void evaluatesAnApprovedTransactionAndReplaysItWithoutCallingRiskAgain() throws Exception {
        int before = riskCalls.get();
        var first = evaluate(bearer("SYSTEM"), "key-int-1", body("TX-INT-1", "C-1", "42.5"));
        assertEquals(200, first.statusCode(), first.body());
        assertEquals("TX-INT-1", json(first).path("transactionId").stringValue());
        assertEquals("APPROVE", json(first).path("decision").stringValue());
        assertNotNull(first.headers().firstValue("X-Trace-Id").orElse(null));
        assertEquals(before + 1, riskCalls.get());

        var replay = evaluate(bearer("SYSTEM"), "key-int-1", body("TX-INT-1", "C-1", "42.5000"));
        assertEquals(200, replay.statusCode());
        assertEquals(json(first), json(replay));
        assertEquals(before + 1, riskCalls.get(), "a replay must not ask risk again");

        var stored = json(get("/api/v1/transactions/TX-INT-1", bearer("ANALYST")));
        assertEquals("EVALUATED", stored.path("status").stringValue());
        assertEquals("C-1", stored.path("customerId").stringValue());
        assertEquals("APPROVE", stored.path("assessment").path("decision").stringValue());
    }

    @Test
    void refusesToReuseAKeyOrATransactionIdForDifferentContent() throws Exception {
        assertEquals(200, evaluate(bearer("SYSTEM"), "key-conf-1", body("TX-CONF-1", "C-1", "10")).statusCode());

        var otherAmount = evaluate(bearer("SYSTEM"), "key-conf-1", body("TX-CONF-1", "C-1", "11"));
        assertEquals(409, otherAmount.statusCode());
        assertEquals("CONFLICT", json(otherAmount).path("error").stringValue());
        assertEquals(409, evaluate(bearer("SYSTEM"), "key-conf-2", body("TX-CONF-1", "C-1", "10")).statusCode());
        assertEquals(409, evaluate(bearer("SYSTEM"), "key-conf-1", body("TX-CONF-9", "C-1", "10")).statusCode());
        assertEquals(404, get("/api/v1/transactions/TX-CONF-9", bearer("ADMIN")).statusCode());
    }

    @Test
    void rejectsInvalidRequestsWithoutLeakingInternals() throws Exception {
        var system = bearer("SYSTEM");
        var bad = new String[] {
            body("TX-VAL-1", "C-1", "-5"),
            body("TX-VAL-1", "C-1", "0"),
            body("TX-VAL-1", "X-1", "10"),
            body("TX-VAL-1", "C-1", "10").replace("MAD", "mad"),
            body("TX-VAL-1", "C-1", "10").replace("{\"V1\":-1.0,\"V2\":0.5}", "{}"),
            body("TX-VAL-1", "C-1", "10").replace("\"timestamp\":\"2026-12-01T10:00:00Z\",", ""),
            body("TX-VAL-1", "C-1", "1.23456"),
            "{not json",
            ""};
        for (String payload : bad) {
            var response = evaluate(system, "key-val", payload);
            assertEquals(400, response.statusCode(), payload);
            assertFalse(response.body().contains("Exception"), "no internal class names in " + response.body());
            assertFalse(response.body().contains("at ma.antifraud"), "no stack trace");
        }
        var fields = evaluate(system, "key-val", body("TX-VAL-1", "C-1", "-5"));
        assertEquals("VALIDATION_ERROR", json(fields).path("error").stringValue());
        assertTrue(json(fields).path("details").size() > 0, "the invalid field is listed");

        var noKey = evaluate(system, null, body("TX-VAL-1", "C-1", "10"));
        assertEquals(400, noKey.statusCode());
        assertEquals(400, evaluate(system, "has space", body("TX-VAL-1", "C-1", "10")).statusCode());
        assertEquals(404, get("/api/v1/transactions/TX-VAL-1", bearer("ADMIN")).statusCode(), "nothing was stored");
    }

    @Test
    void anUnknownOrUnreachableCustomerIsRefusedAndNothingIsStored() throws Exception {
        var unknown = evaluate(bearer("SYSTEM"), "key-nc-1", body("TX-NC-1", "C-404", "10"));
        assertEquals(422, unknown.statusCode());
        assertEquals("CUSTOMER_NOT_FOUND", json(unknown).path("error").stringValue());

        var unavailable = evaluate(bearer("SYSTEM"), "key-nc-2", body("TX-NC-2", "C-503", "10"));
        assertEquals(503, unavailable.statusCode());
        assertEquals("CUSTOMER_UNAVAILABLE", json(unavailable).path("error").stringValue());

        assertEquals(404, get("/api/v1/transactions/TX-NC-1", bearer("ADMIN")).statusCode());
        assertEquals(404, get("/api/v1/transactions/TX-NC-2", bearer("ADMIN")).statusCode());
    }

    @Test
    void aRiskOutageCanBeRetriedWithTheSameKey() throws Exception {
        riskDown.set(true);
        try {
            var down = evaluate(bearer("SYSTEM"), "key-rd-1", body("TX-RD-1", "C-1", "10"));
            assertEquals(503, down.statusCode());
            assertEquals("RISK_UNAVAILABLE", json(down).path("error").stringValue());
        } finally {
            riskDown.set(false);
        }
        var retry = evaluate(bearer("SYSTEM"), "key-rd-1", body("TX-RD-1", "C-1", "10"));
        assertEquals(200, retry.statusCode(), retry.body());
        assertEquals("EVALUATED", json(get("/api/v1/transactions/TX-RD-1", bearer("ADMIN"))).path("status").stringValue());
    }

    @Test
    void aRiskAnswerForAnotherTransactionIsRejected() throws Exception {
        var response = evaluate(bearer("SYSTEM"), "key-bad-1", body("TX-BAD-1", "C-1", "10"));
        assertEquals(502, response.statusCode());
        assertEquals("INVALID_RISK_RESPONSE", json(response).path("error").stringValue());
        var stored = json(get("/api/v1/transactions/TX-BAD-1", bearer("ADMIN")));
        assertEquals("RECEIVED", stored.path("status").stringValue(), "the transaction is not marked evaluated");
        assertTrue(stored.path("assessment").isNull() || stored.path("assessment").isMissingNode());
    }

    // ---------- review completion ----------

    @Test
    void aReviewFinalisesATransactionAndConflictingReviewsAreRefused() throws Exception {
        var evaluated = evaluate(bearer("SYSTEM"), "key-rev-1", body("TX-REV-1", "C-2", "900"));
        assertEquals(200, evaluated.statusCode(), evaluated.body());
        assertEquals("REVIEW", json(evaluated).path("decision").stringValue());
        assertEquals("PENDING_REVIEW", json(get("/api/v1/transactions/TX-REV-1", bearer("ANALYST"))).path("status").stringValue());

        var service = context.getBean(ReviewCompletionService.class);
        var event = UUID.randomUUID();
        service.accept(review(event, "TX-REV-1", 9001, "APPROVED"));

        var finalized = json(get("/api/v1/transactions/TX-REV-1", bearer("ANALYST")));
        assertEquals("FINALIZED", finalized.path("status").stringValue());
        assertEquals(9001, finalized.path("review").path("caseId").longValue());
        assertEquals("APPROVED", finalized.path("review").path("finalDecision").stringValue());
        assertEquals("REVIEW", finalized.path("assessment").path("decision").stringValue(), "the original assessment is kept");

        service.accept(review(event, "TX-REV-1", 9001, "APPROVED"));
        service.accept(review(UUID.randomUUID(), "TX-REV-1", 9001, "APPROVED"));

        assertThrows(InvalidReviewEventException.class, () -> service.accept(review(event, "TX-REV-1", 9001, "REJECTED")),
            "same event id with different content");
        assertThrows(InvalidReviewEventException.class,
            () -> service.accept(review(UUID.randomUUID(), "TX-REV-1", 9001, "REJECTED")), "different final decision");
        assertThrows(InvalidReviewEventException.class,
            () -> service.accept(review(UUID.randomUUID(), "TX-REV-1", 9002, "APPROVED")), "different case");
        assertEquals("APPROVED", json(get("/api/v1/transactions/TX-REV-1", bearer("ANALYST"))).path("review")
            .path("finalDecision").stringValue(), "refused events changed nothing");
    }

    @Test
    void reviewsForUnknownOrNonReviewableTransactionsAreRefused() throws Exception {
        var service = context.getBean(ReviewCompletionService.class);
        assertThrows(InvalidReviewEventException.class,
            () -> service.accept(review(UUID.randomUUID(), "TX-NOPE-1", 9100, "APPROVED")), "unknown transaction");

        assertEquals(200, evaluate(bearer("SYSTEM"), "key-nr-1", body("TX-NR-1", "C-1", "10")).statusCode());
        assertThrows(InvalidReviewEventException.class,
            () -> service.accept(review(UUID.randomUUID(), "TX-NR-1", 9101, "APPROVED")), "transaction did not need a review");
        assertEquals("EVALUATED", json(get("/api/v1/transactions/TX-NR-1", bearer("ADMIN"))).path("status").stringValue());
    }

    @Test
    void aCaseIdCannotBeReusedForAnotherTransaction() throws Exception {
        assertEquals(200, evaluate(bearer("SYSTEM"), "key-reuse-1", body("TX-REV-A", "C-3", "900")).statusCode());
        assertEquals(200, evaluate(bearer("SYSTEM"), "key-reuse-2", body("TX-REV-B", "C-3", "900")).statusCode());
        var service = context.getBean(ReviewCompletionService.class);
        service.accept(review(UUID.randomUUID(), "TX-REV-A", 9200, "REJECTED"));

        assertThrows(InvalidReviewEventException.class,
            () -> service.accept(review(UUID.randomUUID(), "TX-REV-B", 9200, "REJECTED")));
        assertEquals("PENDING_REVIEW", json(get("/api/v1/transactions/TX-REV-B", bearer("ADMIN"))).path("status").stringValue());
    }

    // ---------- queries ----------

    @Test
    void listsTransactionsWithFiltersAndPaging() throws Exception {
        var system = bearer("SYSTEM");
        assertEquals(200, evaluate(system, "key-q-1", body("TX-Q-1", "C-777", "10")).statusCode());
        assertEquals(200, evaluate(system, "key-q-2", body("TX-Q-2", "C-777", "20")).statusCode());
        assertEquals(200, evaluate(system, "key-q-3", body("TX-REVQ-3", "C-777", "30")).statusCode());
        var analyst = bearer("ANALYST");

        var first = json(get("/api/v1/transactions?customerId=C-777&page=0&size=2", analyst));
        assertEquals(3, first.path("totalElements").longValue());
        assertEquals(2, first.path("totalPages").longValue());
        assertEquals(2, first.path("content").size());
        assertEquals("TX-REVQ-3", first.path("content").get(0).path("transactionId").stringValue(), "newest first");

        var second = json(get("/api/v1/transactions?customerId=C-777&page=1&size=2", analyst));
        assertEquals(1, second.path("content").size());

        var pending = json(get("/api/v1/transactions?customerId=C-777&status=PENDING_REVIEW", analyst));
        assertEquals(1, pending.path("totalElements").longValue());
        assertEquals("TX-REVQ-3", pending.path("content").get(0).path("transactionId").stringValue());
        var evaluated = json(get("/api/v1/transactions?customerId=C-777&status=EVALUATED", analyst));
        assertEquals(2, evaluated.path("totalElements").longValue());
        assertEquals(0, json(get("/api/v1/transactions?customerId=C-778", analyst)).path("totalElements").longValue());
    }

    @Test
    void refusesBadPagingAndBadFiltersAndReportsUnknownIds() throws Exception {
        var admin = bearer("ADMIN");
        for (String query : new String[] {"size=0", "size=101", "size=100000", "page=-1", "customerId=bad",
                "customerId=C-1;DROP%20TABLE%20transactions", "customerId=C-12345678901"}) {
            var response = get("/api/v1/transactions?" + query, admin);
            assertEquals(400, response.statusCode(), query);
            assertEquals("VALIDATION_ERROR", json(response).path("error").stringValue(), query);
        }
        assertEquals(200, get("/api/v1/transactions?size=100", admin).statusCode());

        var missing = get("/api/v1/transactions/TX-DOES-NOT-EXIST", admin);
        assertEquals(404, missing.statusCode());
        assertEquals("HTTP_404", json(missing).path("error").stringValue());
    }
}
