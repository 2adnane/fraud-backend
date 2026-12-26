package ma.antifraud.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Starts the real risk service against a real PostgreSQL (Testcontainers). The ML service is replaced by one small
 * local HTTP server, so the whole path is exercised: JWT checks, role rules, validation, decisions, idempotency,
 * the review workflow, the rule history and the outbox rows. RabbitMQ is not needed (the relay is disabled).
 * Skipped automatically when Docker is not available. The first two tests must run first (empty rules table).
 */
@Testcontainers(disabledWithoutDocker = true)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class RiskApiIntegrationTest {
    @Container
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    private static final Map<String, AtomicInteger> mlCalls = new ConcurrentHashMap<>();
    private static final Map<String, String> mlTraces = new ConcurrentHashMap<>();
    private static HttpServer mlServer;
    private static ExecutorService mlThreads;
    private static ConfigurableApplicationContext context;
    private static JdbcTemplate jdbc;
    private static KeyPair signingKey;
    private static Path keyDirectory;
    private static String baseUrl;

    @BeforeAll
    static void start() throws Exception {
        startFakeMl();
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        signingKey = generator.generateKeyPair();
        keyDirectory = Files.createTempDirectory("risk-test-keys");
        Files.writeString(keyDirectory.resolve("k1.pem"), "-----BEGIN PUBLIC KEY-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(signingKey.getPublic().getEncoded())
            + "\n-----END PUBLIC KEY-----\n");

        context = new SpringApplicationBuilder(RiskApplication.class).run(
            "--server.port=0", "--server.address=127.0.0.1",
            "--spring.datasource.url=" + postgres.getJdbcUrl(),
            "--spring.datasource.username=" + postgres.getUsername(),
            "--spring.datasource.password=" + postgres.getPassword(),
            "--spring.security.user.password=test-only-unused",
            "--auth.jwt.public-keys-dir=" + keyDirectory,
            "--risk.ml.predict-url=http://127.0.0.1:" + mlServer.getAddress().getPort() + "/predict",
            "--risk.ml.request-timeout=2s",
            // The circuit breaker is covered by its own unit tests: keep it closed here.
            "--risk.ml.circuit-breaker.window-size=100", "--risk.ml.circuit-breaker.minimum-calls=100",
            "--risk.review.allowed-comments=CUSTOMER_CONFIRMED,FRAUD_CONFIRMED",
            "--logging.level.root=WARN", "--spring.main.banner-mode=off");
        baseUrl = "http://127.0.0.1:" + context.getEnvironment().getProperty("local.server.port");
        jdbc = context.getBean(JdbcTemplate.class);
    }

    @AfterAll
    static void stop() throws Exception {
        if (context != null) context.close();
        if (mlServer != null) mlServer.stop(0);
        if (mlThreads != null) mlThreads.shutdownNow();
        if (keyDirectory != null) {
            try (var files = Files.list(keyDirectory)) { for (Path p : files.toList()) Files.deleteIfExists(p); }
            Files.deleteIfExists(keyDirectory);
        }
    }

    // ---------- fake ML service ----------

    private static void startFakeMl() throws IOException {
        mlServer = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        mlServer.createContext("/predict", exchange -> {
            String transaction = JSON.readTree(exchange.getRequestBody().readAllBytes()).path("transaction_id").asString();
            mlCalls.computeIfAbsent(transaction, key -> new AtomicInteger()).incrementAndGet();
            String trace = exchange.getRequestHeaders().getFirst("X-Trace-Id");
            mlTraces.put(transaction, trace == null ? "" : trace);
            if (transaction.startsWith("T-DOWN")) {
                respond(exchange, 503, "{}");
            } else if (transaction.startsWith("T-BAD")) {
                respond(exchange, 200, "{\"unexpected\":true}");
            } else if (transaction.startsWith("T-HIGH")) {
                respond(exchange, 200, prediction(transaction, 0.95, 0.1));
            } else if (transaction.startsWith("T-MID")) {
                respond(exchange, 200, prediction(transaction, 0.9, 0.1));
            } else if (transaction.startsWith("T-UNC")) {
                respond(exchange, 200, prediction(transaction, 0.5, 0.6));
            } else {
                respond(exchange, 200, prediction(transaction, 0.05, 0.1));
            }
        });
        mlThreads = Executors.newCachedThreadPool();
        mlServer.setExecutor(mlThreads);
        mlServer.start();
    }

    private static String prediction(String transaction, double probability, double uncertainty) {
        return "{\"transaction_id\":\"" + transaction + "\",\"prediction\":0,\"probability\":" + probability
            + ",\"uncertainty\":" + uncertainty + ",\"model_version\":\"m-1\",\"inference_ms\":5}";
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var out = exchange.getResponseBody()) { out.write(bytes); }
    }

    // ---------- helpers ----------

    private static String token(String role, String subject, KeyPair key, String audience, Date expires) throws Exception {
        var claims = new JWTClaimsSet.Builder().issuer("fraud-auth").subject(subject).audience(audience)
            .claim("role", role).issueTime(new Date()).expirationTime(expires).build();
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims);
        jwt.sign(new RSASSASigner((RSAPrivateKey) key.getPrivate()));
        return jwt.serialize();
    }

    private static String bearer(String role, String subject) throws Exception {
        return "Bearer " + token(role, subject, signingKey, "fraud-platform", new Date(System.currentTimeMillis() + 300_000));
    }

    private static String bearer(String role) throws Exception { return bearer(role, role.toLowerCase() + "-1"); }

    private static HttpResponse<String> send(String method, String path, String authorization, String body,
            Map<String, String> headers) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(baseUrl + path)).header("Content-Type", "application/json");
        if (authorization != null) builder.header("Authorization", authorization);
        headers.forEach(builder::header);
        builder.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> send(String method, String path, String authorization, String body) throws Exception {
        return send(method, path, authorization, body, Map.of());
    }

    private static HttpResponse<String> get(String path, String authorization) throws Exception {
        return send("GET", path, authorization, null);
    }

    private static String assessBody(String transaction) {
        return "{\"transactionId\":\"%s\",\"customerId\":\"C-1\",\"features\":{\"V1\":-1.0,\"V2\":0.5}}".formatted(transaction);
    }

    private static HttpResponse<String> assess(String transaction) throws Exception {
        return send("POST", "/internal/risk/assess", bearer("SERVICE"), assessBody(transaction));
    }

    private static String thresholds(String probability, String uncertainty) {
        return "{\"probabilityThreshold\":" + probability + ",\"uncertaintyThreshold\":" + uncertainty + "}";
    }

    private static void ensureRules() throws Exception {
        assertEquals(200, send("PUT", "/api/v1/decision-rules", bearer("ADMIN", "admin-1"), thresholds("0.8", "0.25")).statusCode());
    }

    private static JsonNode json(HttpResponse<String> response) { return JSON.readTree(response.body()); }

    private static boolean absent(JsonNode node) { return node.isMissingNode() || node.isNull(); }

    private static String unique(String prefix) { return prefix + "-" + UUID.randomUUID(); }

    private static List<String> events(String transaction) {
        return jdbc.queryForList("SELECT routing_key FROM outbox_events WHERE payload->'payload'->>'transaction_id' = ?",
            String.class, transaction);
    }

    private static long storedDecisions(String transaction) {
        return jdbc.queryForObject("SELECT count(*) FROM risk_decisions WHERE transaction_id = ?", Long.class, transaction);
    }

    private static long caseIdOf(String transaction) {
        return jdbc.queryForObject("SELECT id FROM review_cases WHERE transaction_id = ?", Long.class, transaction);
    }

    /** A fresh transaction the model is unsure about: it always opens a review case. */
    private static long newReviewCase() throws Exception {
        ensureRules();
        String transaction = unique("T-UNC");
        assertEquals(200, assess(transaction).statusCode());
        return caseIdOf(transaction);
    }

    private static HttpResponse<String> claim(long id, String analyst) throws Exception {
        return send("POST", "/api/v1/review-cases/" + id + "/claim", bearer("ANALYST", analyst), null);
    }

    private static HttpResponse<String> close(long id, String analyst, String decision, String comment) throws Exception {
        return send("PUT", "/api/v1/review-cases/" + id, bearer("ANALYST", analyst),
            "{\"finalDecision\":\"" + decision + "\",\"comment\":\"" + comment + "\"}");
    }

    private static long rulesEvents() {
        return jdbc.queryForObject("SELECT count(*) FROM outbox_events WHERE routing_key = 'rules.changed'", Long.class);
    }

    // ---------- rules (first two tests: the table starts empty) ----------

    @Test
    @Order(1)
    void withoutRulesNothingIsDecidedAndTheModelIsNotCalled() throws Exception {
        String transaction = unique("T-NORULES");
        var response = assess(transaction);

        assertEquals(503, response.statusCode());
        assertEquals("RULES_UNAVAILABLE", json(response).path("error").asString());
        assertFalse(mlCalls.containsKey(transaction), "the model must not be called without rules");
        assertEquals(0, storedDecisions(transaction));

        var rules = get("/api/v1/decision-rules", bearer("ANALYST"));
        assertEquals(200, rules.statusCode());
        assertTrue(absent(json(rules).path("active")));
        assertEquals(0, json(rules).path("content").size());
        assertEquals(0, json(rules).path("totalElements").asInt());
    }

    @Test
    @Order(2)
    void anAdminVersionsTheRulesAndEveryRealChangeIsAnEvent() throws Exception {
        long events = rulesEvents();
        var admin = bearer("ADMIN", "admin-1");

        var first = send("PUT", "/api/v1/decision-rules", admin, thresholds("0.8", "0.25"));
        assertEquals(200, first.statusCode());
        int version = json(first).path("version").asInt();
        assertTrue(json(first).path("active").asBoolean());
        assertEquals("admin-1", json(first).path("createdBy").asString(), "the author is the verified token subject");
        assertEquals(events + 1, rulesEvents());

        var same = send("PUT", "/api/v1/decision-rules", admin, thresholds("0.8", "0.25"));
        assertEquals(version, json(same).path("version").asInt(), "unchanged thresholds do not create a version");
        assertEquals(events + 1, rulesEvents());

        var changed = send("PUT", "/api/v1/decision-rules", admin, thresholds("0.9", "0.3"));
        assertEquals(version + 1, json(changed).path("version").asInt());
        assertEquals(events + 2, rulesEvents());

        var list = json(get("/api/v1/decision-rules", bearer("ANALYST")));
        assertEquals(version + 1, list.path("active").path("version").asInt());
        assertEquals(version + 1, list.path("content").path(0).path("version").asInt(), "history is newest first");
        assertFalse(list.path("content").path(1).path("active").asBoolean(), "only one version is active");
        assertEquals(2, list.path("totalElements").asInt());

        var page = json(get("/api/v1/decision-rules?page=1&size=1", bearer("ADMIN")));
        assertEquals(1, page.path("content").size());
        assertEquals(version, page.path("content").path(0).path("version").asInt());
        assertEquals(2, page.path("totalPages").asInt());

        assertEquals(200, send("PUT", "/api/v1/decision-rules", admin, thresholds("0.8", "0.25")).statusCode());
        assertEquals(events + 3, rulesEvents());
        assertEquals("admin-1", jdbc.queryForObject("""
            SELECT payload->'payload'->>'author' FROM outbox_events WHERE routing_key = 'rules.changed'
            ORDER BY id DESC LIMIT 1""", String.class));
    }

    @Test
    void newThresholdsChangeTheNextDecisionsAndAreRecordedWithThem() throws Exception {
        ensureRules();
        String before = unique("T-MID");
        assertEquals("BLOCK", json(assess(before)).path("decision").asString());
        try {
            assertEquals(200, send("PUT", "/api/v1/decision-rules", bearer("ADMIN", "admin-1"), thresholds("0.99", "0.3")).statusCode());
            String after = unique("T-MID");
            assertEquals("APPROVE", json(assess(after)).path("decision").asString());
            assertEquals(0.99, jdbc.queryForObject("SELECT probability_threshold FROM risk_decisions WHERE transaction_id = ?",
                Double.class, after), 1e-9);
            assertEquals(0.8, jdbc.queryForObject("SELECT probability_threshold FROM risk_decisions WHERE transaction_id = ?",
                Double.class, before), 1e-9, "an old decision keeps the thresholds it was taken with");
        } finally {
            ensureRules();
        }
    }

    @Test
    void ruleInputsAreValidated() throws Exception {
        ensureRules();
        var admin = bearer("ADMIN");
        for (String body : new String[] {thresholds("1.5", "0.2"), thresholds("-0.1", "0.2"), "{}",
                "{\"probabilityThreshold\":0.5}", "{\"probabilityThreshold\":\"abc\",\"uncertaintyThreshold\":0.2}", "not json", ""}) {
            var response = send("PUT", "/api/v1/decision-rules", admin, body);
            assertEquals(400, response.statusCode(), body);
            assertEquals("VALIDATION_ERROR", json(response).path("error").asString(), body);
        }
        for (String query : new String[] {"?size=0", "?size=101", "?page=-1"}) {
            assertEquals(400, get("/api/v1/decision-rules" + query, admin).statusCode(), query);
        }
    }

    // ---------- authentication and authorisation ----------

    @Test
    void everyBusinessEndpointAnswers401WithAJsonBodyWithoutAToken() throws Exception {
        String[][] endpoints = {
            {"POST", "/internal/risk/assess"}, {"GET", "/api/v1/review-cases"}, {"GET", "/api/v1/review-cases/1"},
            {"POST", "/api/v1/review-cases/1/claim"}, {"PUT", "/api/v1/review-cases/1"},
            {"GET", "/api/v1/decision-rules"}, {"PUT", "/api/v1/decision-rules"}};
        for (String[] endpoint : endpoints) {
            var response = send(endpoint[0], endpoint[1], null, "{}");
            assertEquals(401, response.statusCode(), endpoint[1]);
            assertEquals("Bearer", response.headers().firstValue("WWW-Authenticate").orElse(null));
            assertEquals("UNAUTHORIZED", json(response).path("error").asString());
        }
    }

    @Test
    void rejectsForgedExpiredAndMisaddressedTokens() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var attacker = generator.generateKeyPair();
        var future = new Date(System.currentTimeMillis() + 300_000);
        String transaction = unique("T-FORGED");
        var bad = new String[] {
            token("SERVICE", "svc", attacker, "fraud-platform", future),
            token("SERVICE", "svc", signingKey, "fraud-platform", new Date(System.currentTimeMillis() - 3_600_000)),
            token("SERVICE", "svc", signingKey, "another-platform", future),
            token("GUEST", "svc", signingKey, "fraud-platform", future),
            new PlainJWT(new JWTClaimsSet.Builder().issuer("fraud-auth").subject("svc").audience("fraud-platform")
                .claim("role", "SERVICE").expirationTime(future).build()).serialize(),
            "not.a.token"};
        for (String token : bad) {
            var response = send("POST", "/internal/risk/assess", "Bearer " + token, assessBody(transaction));
            assertEquals(401, response.statusCode(), token);
        }
        assertFalse(mlCalls.containsKey(transaction));
        assertEquals(0, storedDecisions(transaction));
    }

    @Test
    void eachEndpointIsReservedForItsRoles() throws Exception {
        ensureRules();
        String body = "{\"finalDecision\":\"APPROVED\",\"comment\":\"CUSTOMER_CONFIRMED\"}";
        for (String role : new String[] {"SYSTEM", "ANALYST", "ADMIN"}) {
            assertEquals(403, send("POST", "/internal/risk/assess", bearer(role), assessBody(unique("T-ROLE"))).statusCode(), role);
        }
        assertEquals(200, assess(unique("T-ROLE")).statusCode());

        for (String role : new String[] {"SYSTEM", "SERVICE"}) {
            assertEquals(403, get("/api/v1/review-cases", bearer(role)).statusCode(), role);
            assertEquals(403, get("/api/v1/review-cases/1", bearer(role)).statusCode(), role);
            assertEquals(403, get("/api/v1/decision-rules", bearer(role)).statusCode(), role);
        }
        for (String role : new String[] {"ANALYST", "ADMIN"}) {
            assertEquals(200, get("/api/v1/review-cases", bearer(role)).statusCode(), role);
            assertEquals(200, get("/api/v1/decision-rules", bearer(role)).statusCode(), role);
        }
        for (String role : new String[] {"SYSTEM", "SERVICE", "ADMIN"}) {
            assertEquals(403, send("POST", "/api/v1/review-cases/1/claim", bearer(role), null).statusCode(), role);
            assertEquals(403, send("PUT", "/api/v1/review-cases/1", bearer(role), body).statusCode(), role);
        }
        for (String role : new String[] {"SYSTEM", "SERVICE", "ANALYST"}) {
            assertEquals(403, send("PUT", "/api/v1/decision-rules", bearer(role), thresholds("0.8", "0.25")).statusCode(), role);
        }
        var forbidden = send("PUT", "/api/v1/decision-rules", bearer("ANALYST"), thresholds("0.8", "0.25"));
        assertEquals("FORBIDDEN", json(forbidden).path("error").asString());
    }

    @Test
    void everythingElseIsDenied() throws Exception {
        assertEquals(403, get("/api/v1/other", bearer("ADMIN")).statusCode());
        assertEquals(403, send("DELETE", "/api/v1/review-cases/1", bearer("ADMIN"), null).statusCode());
        assertEquals(403, send("POST", "/api/v1/decision-rules", bearer("ADMIN"), "{}").statusCode());
        assertEquals(403, get("/actuator/env", bearer("ADMIN")).statusCode());
    }

    @Test
    void healthAndMetricsArePublicAndDoNotShowDetails() throws Exception {
        var health = get("/actuator/health", null);
        assertTrue(health.statusCode() == 200 || health.statusCode() == 503, "health must not require a token");
        assertFalse(health.body().contains("jdbc"), "health must not reveal infrastructure details");

        var metrics = get("/actuator/prometheus", null);
        assertEquals(200, metrics.statusCode());
        assertThat(metrics.body()).contains("risk_decisions_stored", "risk_reviews_open", "risk_ml_circuit_state");
    }

    // ---------- assessment ----------

    @Test
    void decisionsFollowTheRulesAndEachOneWritesItsOutboxEvents() throws Exception {
        ensureRules();

        String low = unique("T-LOW");
        var approved = json(assess(low));
        assertEquals("APPROVE", approved.path("decision").asString());
        assertEquals("LOW_RISK", approved.path("reason").asString());
        assertEquals(0.05, approved.path("fraudProbability").asDouble(), 1e-9);
        assertEquals(0.1, approved.path("uncertainty").asDouble(), 1e-9);
        assertEquals("m-1", approved.path("modelVersion").asString());
        assertThat(events(low)).containsExactly("transaction.evaluated");

        String high = unique("T-HIGH");
        var blocked = json(assess(high));
        assertEquals("BLOCK", blocked.path("decision").asString());
        assertEquals("HIGH_PROBABILITY", blocked.path("reason").asString());
        assertThat(events(high)).containsExactlyInAnyOrder("transaction.evaluated", "transaction.blocked");

        String unsure = unique("T-UNC");
        var review = json(assess(unsure));
        assertEquals("REVIEW", review.path("decision").asString());
        assertEquals("HIGH_UNCERTAINTY", review.path("reason").asString());
        assertThat(events(unsure)).containsExactlyInAnyOrder("transaction.evaluated", "transaction.review");
        assertEquals("OPEN", jdbc.queryForObject("SELECT status FROM review_cases WHERE transaction_id = ?", String.class, unsure));
        assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM review_cases WHERE transaction_id = ?", Long.class, low));
    }

    @Test
    void whenTheModelIsDownTheTransactionGoesToReviewWithoutScores() throws Exception {
        ensureRules();
        String transaction = unique("T-DOWN");

        var response = assess(transaction);

        assertEquals(200, response.statusCode());
        assertEquals("REVIEW", json(response).path("decision").asString());
        assertEquals("FALLBACK", json(response).path("reason").asString());
        assertTrue(absent(json(response).path("fraudProbability")));
        assertTrue(absent(json(response).path("modelVersion")));
        assertThat(events(transaction)).containsExactlyInAnyOrder("transaction.evaluated", "transaction.review");
    }

    @Test
    void anInvalidModelAnswerIsABadGatewayAndNothingIsStored() throws Exception {
        ensureRules();
        String transaction = unique("T-BAD");

        var response = assess(transaction);

        assertEquals(502, response.statusCode());
        assertEquals("INVALID_ML_RESPONSE", json(response).path("error").asString());
        assertFalse(response.body().contains("unexpected"), "the upstream body must not be echoed");
        assertEquals(0, storedDecisions(transaction));
        assertThat(events(transaction)).isEmpty();
    }

    @Test
    void replayingATransactionReturnsTheStoredDecisionWithoutCallingTheModelAgain() throws Exception {
        ensureRules();
        String transaction = unique("T-HIGH");

        var first = assess(transaction);
        var second = assess(transaction);

        assertEquals(200, second.statusCode());
        assertEquals(json(first), json(second));
        assertEquals(1, mlCalls.get(transaction).get());
        assertEquals(1, storedDecisions(transaction));
        assertThat(events(transaction)).hasSize(2);
    }

    @Test
    void parallelAssessmentsOfTheSameTransactionProduceOneDecision() throws Exception {
        ensureRules();
        String transaction = unique("T-HIGH");
        var pool = Executors.newFixedThreadPool(6);
        try {
            List<Callable<HttpResponse<String>>> calls = new ArrayList<>();
            for (int i = 0; i < 6; i++) calls.add(() -> assess(transaction));
            for (var future : pool.invokeAll(calls)) {
                var response = future.get();
                assertEquals(200, response.statusCode());
                assertEquals("BLOCK", json(response).path("decision").asString());
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1, storedDecisions(transaction));
        assertThat(events(transaction)).containsExactlyInAnyOrder("transaction.evaluated", "transaction.blocked");
    }

    @Test
    void requestsAreValidatedAndNeverLeakInternals() throws Exception {
        ensureRules();
        String features = "{\"V1\":1.0}";
        var tooManyFeatures = new StringBuilder("{");
        for (int i = 0; i < 513; i++) tooManyFeatures.append(i == 0 ? "" : ",").append("\"f").append(i).append("\":1.0");
        tooManyFeatures.append("}");
        String[] bodies = {
            "{\"transactionId\":\"\",\"customerId\":\"C-1\",\"features\":" + features + "}",
            "{\"customerId\":\"C-1\",\"features\":" + features + "}",
            "{\"transactionId\":\"T-1\",\"customerId\":\"\",\"features\":" + features + "}",
            "{\"transactionId\":\"T-1\",\"customerId\":\"" + "c".repeat(31) + "\",\"features\":" + features + "}",
            "{\"transactionId\":\"" + "t".repeat(101) + "\",\"customerId\":\"C-1\",\"features\":" + features + "}",
            "{\"transactionId\":\"T 1\",\"customerId\":\"C-1\",\"features\":" + features + "}",
            "{\"transactionId\":\"T-1\",\"customerId\":\"C-1\"}",
            "{\"transactionId\":\"T-1\",\"customerId\":\"C-1\",\"features\":{}}",
            "{\"transactionId\":\"T-1\",\"customerId\":\"C-1\",\"features\":{\"V1\":null}}",
            "{\"transactionId\":\"T-1\",\"customerId\":\"C-1\",\"features\":{\"V1\":\"text\"}}",
            "{\"transactionId\":\"T-1\",\"customerId\":\"C-1\",\"features\":" + tooManyFeatures + "}",
            "not json", ""};
        for (String body : bodies) {
            var response = send("POST", "/internal/risk/assess", bearer("SERVICE"), body);
            String label = body.length() > 80 ? body.substring(0, 80) : body;
            assertEquals(400, response.statusCode(), label);
            assertEquals("VALIDATION_ERROR", json(response).path("error").asString(), label);
            assertFalse(response.body().contains("Exception"), "no class names in " + label);
        }
        var blank = send("POST", "/internal/risk/assess", bearer("SERVICE"), bodies[0]);
        assertThat(json(blank).path("details").toString()).contains("transactionId");
        assertEquals(0, storedDecisions("T-1"));
    }

    @Test
    void theTraceIdIsKeptWhenSafeReplacedWhenNotAndSentToTheModel() throws Exception {
        ensureRules();
        String kept = unique("T-LOW");
        var response = send("POST", "/internal/risk/assess", bearer("SERVICE"), assessBody(kept), Map.of("X-Trace-Id", "trace-abc_1"));
        assertEquals("trace-abc_1", response.headers().firstValue("X-Trace-Id").orElse(null));
        assertEquals("trace-abc_1", mlTraces.get(kept));
        assertEquals("trace-abc_1", jdbc.queryForObject(
            "SELECT payload->>'trace_id' FROM outbox_events WHERE payload->'payload'->>'transaction_id' = ?", String.class, kept));

        String replaced = unique("T-LOW");
        var other = send("POST", "/internal/risk/assess", bearer("SERVICE"), assessBody(replaced), Map.of("X-Trace-Id", "bad trace!"));
        String generated = other.headers().firstValue("X-Trace-Id").orElse("");
        assertThat(UUID.fromString(generated)).isNotNull();
        assertEquals(generated, mlTraces.get(replaced));
    }

    // ---------- review workflow ----------

    @Test
    void aCaseCanBeClaimedByOneAnalystOnlyAndTheSameAnalystMayClaimAgain() throws Exception {
        long id = newReviewCase();

        var claimed = claim(id, "analyst-1");
        assertEquals(200, claimed.statusCode());
        assertEquals("analyst-1", json(claimed).path("assignedAnalyst").asString());
        assertEquals("OPEN", json(claimed).path("status").asString());

        assertEquals(200, claim(id, "analyst-1").statusCode());
        var rival = claim(id, "analyst-2");
        assertEquals(409, rival.statusCode());
        assertEquals("ALREADY_CLAIMED", json(rival).path("error").asString());

        var seen = get("/api/v1/review-cases/" + id, bearer("ADMIN"));
        assertEquals(200, seen.statusCode());
        assertEquals("analyst-1", json(seen).path("assignedAnalyst").asString());
    }

    @Test
    void aCaseIsClosedOnlyByItsOwnerWithAnApprovedCommentAndTheClosureIsIdempotent() throws Exception {
        long id = newReviewCase();

        var unassigned = close(id, "analyst-1", "APPROVED", "CUSTOMER_CONFIRMED");
        assertEquals(409, unassigned.statusCode());
        assertEquals("NOT_ASSIGNED", json(unassigned).path("error").asString());

        assertEquals(200, claim(id, "analyst-1").statusCode());
        var stranger = close(id, "analyst-2", "APPROVED", "CUSTOMER_CONFIRMED");
        assertEquals(403, stranger.statusCode());
        assertEquals("NOT_OWNER", json(stranger).path("error").asString());

        var freeText = close(id, "analyst-1", "APPROVED", "please call 0600000000");
        assertEquals(400, freeText.statusCode());
        assertEquals("INVALID_COMMENT", json(freeText).path("error").asString());
        for (String body : new String[] {"{\"finalDecision\":\"APPROVED\",\"comment\":\"\"}",
                "{\"comment\":\"CUSTOMER_CONFIRMED\"}", "{\"finalDecision\":\"MAYBE\",\"comment\":\"CUSTOMER_CONFIRMED\"}"}) {
            var invalid = send("PUT", "/api/v1/review-cases/" + id, bearer("ANALYST", "analyst-1"), body);
            assertEquals(400, invalid.statusCode(), body);
            assertEquals("VALIDATION_ERROR", json(invalid).path("error").asString(), body);
        }
        assertEquals("OPEN", jdbc.queryForObject("SELECT status FROM review_cases WHERE id = ?", String.class, id));

        var closed = close(id, "analyst-1", "APPROVED", " CUSTOMER_CONFIRMED ");
        assertEquals(200, closed.statusCode());
        assertEquals("CLOSED", json(closed).path("status").asString());
        assertEquals("APPROVED", json(closed).path("finalDecision").asString());
        assertEquals("CUSTOMER_CONFIRMED", json(closed).path("comment").asString(), "the comment is stored trimmed");

        String transaction = jdbc.queryForObject("SELECT transaction_id FROM review_cases WHERE id = ?", String.class, id);
        assertEquals(1, jdbc.queryForObject("""
            SELECT count(*) FROM outbox_events WHERE routing_key = 'review.completed' AND payload->'payload'->>'transaction_id' = ?
            """, Long.class, transaction));
        assertEquals("analyst-1", jdbc.queryForObject("""
            SELECT payload->'payload'->>'analyst_id' FROM outbox_events WHERE routing_key = 'review.completed'
            AND payload->'payload'->>'transaction_id' = ?""", String.class, transaction));

        var replay = close(id, "analyst-1", "APPROVED", "CUSTOMER_CONFIRMED");
        assertEquals(200, replay.statusCode());
        assertEquals(json(closed), json(replay));
        assertEquals(1, jdbc.queryForObject("""
            SELECT count(*) FROM outbox_events WHERE routing_key = 'review.completed' AND payload->'payload'->>'transaction_id' = ?
            """, Long.class, transaction), "a replay must not publish a second event");

        for (var conflicting : List.of(close(id, "analyst-1", "REJECTED", "CUSTOMER_CONFIRMED"),
                close(id, "analyst-1", "APPROVED", "FRAUD_CONFIRMED"))) {
            assertEquals(409, conflicting.statusCode());
            assertEquals("CONFLICT", json(conflicting).path("error").asString());
        }
        var late = claim(id, "analyst-1");
        assertEquals(409, late.statusCode());
        assertEquals("CASE_CLOSED", json(late).path("error").asString());
    }

    @Test
    void unknownCasesAnswer404AndBadIdsAnswer400() throws Exception {
        for (var response : List.of(get("/api/v1/review-cases/999999999", bearer("ANALYST")), claim(999_999_999L, "analyst-1"),
                close(999_999_999L, "analyst-1", "APPROVED", "CUSTOMER_CONFIRMED"))) {
            assertEquals(404, response.statusCode());
            assertEquals("NOT_FOUND", json(response).path("error").asString());
        }
        var zero = get("/api/v1/review-cases/0", bearer("ANALYST"));
        assertEquals(400, zero.statusCode());
        assertEquals("VALIDATION_ERROR", json(zero).path("error").asString());
    }

    @Test
    void theCaseListIsFilteredAndPaged() throws Exception {
        long open = newReviewCase();
        long finished = newReviewCase();
        assertEquals(200, claim(finished, "analyst-1").statusCode());
        assertEquals(200, close(finished, "analyst-1", "REJECTED", "FRAUD_CONFIRMED").statusCode());

        var openList = json(get("/api/v1/review-cases?status=OPEN&size=100", bearer("ANALYST")));
        List<Long> openIds = new ArrayList<>();
        for (JsonNode item : openList.path("content")) {
            assertEquals("OPEN", item.path("status").asString());
            openIds.add(item.path("id").asLong());
        }
        assertThat(openIds).contains(open).doesNotContain(finished);

        var closedList = json(get("/api/v1/review-cases?status=CLOSED&size=100", bearer("ADMIN")));
        List<Long> closedIds = new ArrayList<>();
        for (JsonNode item : closedList.path("content")) closedIds.add(item.path("id").asLong());
        assertThat(closedIds).contains(finished).doesNotContain(open);

        var paged = json(get("/api/v1/review-cases?size=1&page=0", bearer("ANALYST")));
        assertEquals(1, paged.path("content").size());
        assertEquals(paged.path("totalElements").asLong(), paged.path("totalPages").asLong(), "one item per page");
        assertTrue(paged.path("totalElements").asLong() >= 2);

        for (String query : new String[] {"?size=0", "?size=101", "?page=-1"}) {
            assertEquals(400, get("/api/v1/review-cases" + query, bearer("ANALYST")).statusCode(), query);
        }
    }
}
