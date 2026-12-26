package ma.antifraud.transaction.client;

import static ma.antifraud.transaction.evaluation.EvaluationException.Code.INVALID_RISK_RESPONSE;
import static ma.antifraud.transaction.evaluation.EvaluationException.Code.RISK_UNAVAILABLE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import ma.antifraud.transaction.evaluation.CustomerLookup;
import ma.antifraud.transaction.evaluation.DecisionResponse;
import ma.antifraud.transaction.evaluation.EvaluationException;
import ma.antifraud.transaction.evaluation.EvaluationRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/** The HTTP clients that call auth, customer and risk, tested against a small local fake server. */
class BackendClientsTest {
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String TOKEN_OK = "{\"accessToken\":\"tok-1\",\"tokenType\":\"Bearer\",\"expiresIn\":300}";
    static final String APPROVE = "{\"transactionId\":\"TX-1\",\"decision\":\"APPROVE\",\"fraudProbability\":0.02,"
        + "\"uncertainty\":0.1,\"modelVersion\":\"m-1\",\"reason\":\"LOW_RISK\"}";
    static final String FALLBACK = "{\"transactionId\":\"TX-1\",\"decision\":\"REVIEW\",\"fraudProbability\":null,"
        + "\"uncertainty\":null,\"modelVersion\":null,\"reason\":\"FALLBACK\"}";

    static final class FakeBackend implements AutoCloseable {
        final HttpServer server;
        final ExecutorService executor = Executors.newCachedThreadPool();
        volatile int tokenStatus = 200;
        volatile String tokenBody = TOKEN_OK;
        volatile int customerStatus = 200;
        volatile String customerBody = "{\"customerId\":\"C-1\"}";
        volatile int riskStatus = 200;
        volatile String riskBody = APPROVE;
        volatile long riskDelayMillis = 0;
        volatile String location;
        final AtomicInteger tokenCalls = new AtomicInteger();
        volatile String tokenRequestBody, authorization, trace, customerPath, riskRequestBody;

        FakeBackend() throws IOException {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/token", exchange -> {
                tokenCalls.incrementAndGet();
                tokenRequestBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                respond(exchange, tokenStatus, tokenBody);
            });
            server.createContext("/customers", exchange -> {
                authorization = exchange.getRequestHeaders().getFirst("Authorization");
                trace = exchange.getRequestHeaders().getFirst("X-Trace-Id");
                customerPath = exchange.getRequestURI().getPath();
                respond(exchange, customerStatus, customerBody);
            });
            server.createContext("/risk", exchange -> {
                authorization = exchange.getRequestHeaders().getFirst("Authorization");
                trace = exchange.getRequestHeaders().getFirst("X-Trace-Id");
                riskRequestBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                if (riskDelayMillis > 0) {
                    try { Thread.sleep(riskDelayMillis); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                }
                respond(exchange, riskStatus, riskBody);
            });
            server.setExecutor(executor);
            server.start();
        }

        String base() { return "http://127.0.0.1:" + server.getAddress().getPort(); }

        private void respond(HttpExchange exchange, int status, String body) throws IOException {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            if (location != null) exchange.getResponseHeaders().add("Location", location);
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            try (var out = exchange.getResponseBody()) { out.write(bytes); }
        }

        private boolean closed;

        @Override
        public synchronized void close() {
            if (closed) return;
            closed = true;
            server.stop(0);
            executor.shutdownNow();
        }
    }

    FakeBackend backend;

    @BeforeEach
    void start() throws IOException { backend = new FakeBackend(); }

    @AfterEach
    void stop() { backend.close(); }

    BackendClients clients() { return clients("secret-for-tests", Duration.ofSeconds(2), Duration.ofSeconds(2)); }

    BackendClients clients(String secret, Duration timeout, Duration riskTimeout) {
        return new BackendClients(JSON, URI.create(backend.base() + "/token"), backend.base() + "/customers/",
            URI.create(backend.base() + "/risk"), "transaction-service@service.internal", secret,
            timeout, riskTimeout, Duration.ofSeconds(2));
    }

    static EvaluationRequest request() {
        return new EvaluationRequest("TX-1", "C-1", new java.math.BigDecimal("42"), "MAD",
            Instant.parse("2026-12-01T10:00:00Z"), Map.of("V1", -1.0));
    }

    // ---- customer lookup ----

    @Test
    void findsAnExistingCustomerAndSendsAServiceTokenAndTheTraceId() {
        var result = clients().lookup("C-1", "trace-9");

        assertThat(result).isEqualTo(CustomerLookup.Result.FOUND);
        assertThat(backend.customerPath).isEqualTo("/customers/C-1");
        assertThat(backend.authorization).isEqualTo("Bearer tok-1");
        assertThat(backend.trace).isEqualTo("trace-9");
        var credentials = JSON.readTree(backend.tokenRequestBody);
        assertThat(credentials.path("clientId").stringValue()).isEqualTo("transaction-service@service.internal");
        assertThat(credentials.path("clientSecret").stringValue()).isEqualTo("secret-for-tests");
    }

    @Test
    void reportsAnUnknownCustomerAsNotFound() {
        backend.customerStatus = 404;
        backend.customerBody = "{}";
        assertThat(clients().lookup("C-1", "t")).isEqualTo(CustomerLookup.Result.NOT_FOUND);
    }

    @Test
    void treatsEveryOtherCustomerAnswerAsUnavailableSoNothingIsAdmittedBlindly() {
        for (int status : new int[] {400, 401, 403, 500, 503}) {
            backend.customerStatus = status;
            backend.customerBody = "{}";
            assertThat(clients().lookup("C-1", "t")).as("HTTP " + status).isEqualTo(CustomerLookup.Result.UNAVAILABLE);
        }
        backend.customerStatus = 200;
        for (String body : new String[] {"{}", "{\"customerId\":\"C-2\"}", "{\"customerId\":42}", "not json", "null"}) {
            backend.customerBody = body;
            assertThat(clients().lookup("C-1", "t")).as(body).isEqualTo(CustomerLookup.Result.UNAVAILABLE);
        }
    }

    @Test
    void doesNotFollowRedirects() {
        backend.customerStatus = 302;
        backend.customerBody = "";
        backend.location = backend.base() + "/elsewhere";
        assertThat(clients().lookup("C-1", "t")).isEqualTo(CustomerLookup.Result.UNAVAILABLE);
    }

    @Test
    void reusesTheTokenUntilItIsRejectedThenFetchesANewOne() {
        var clients = clients();
        clients.lookup("C-1", "t");
        clients.lookup("C-1", "t");
        assertThat(backend.tokenCalls).hasValue(1);

        backend.customerStatus = 401;
        assertThat(clients.lookup("C-1", "t")).isEqualTo(CustomerLookup.Result.UNAVAILABLE);
        backend.customerStatus = 200;
        assertThat(clients.lookup("C-1", "t")).isEqualTo(CustomerLookup.Result.FOUND);
        assertThat(backend.tokenCalls).hasValue(2);
    }

    @Test
    void refusesToCallAnyoneWithoutServiceCredentials() {
        var clients = clients("", Duration.ofSeconds(2), Duration.ofSeconds(2));

        assertThat(clients.lookup("C-1", "t")).isEqualTo(CustomerLookup.Result.UNAVAILABLE);
        assertThatThrownBy(() -> clients.assess(request(), "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(RISK_UNAVAILABLE));
        assertThat(backend.tokenCalls).hasValue(0);
    }

    @Test
    void rejectsEveryDoubtfulTokenResponse() {
        var bad = new String[] {
            "{\"accessToken\":\"\",\"tokenType\":\"Bearer\",\"expiresIn\":300}",
            "{\"tokenType\":\"Bearer\",\"expiresIn\":300}",
            "{\"accessToken\":\"x\",\"tokenType\":\"Basic\",\"expiresIn\":300}",
            "{\"accessToken\":\"x\",\"tokenType\":\"Bearer\",\"expiresIn\":0}",
            "{\"accessToken\":\"x\",\"tokenType\":\"Bearer\",\"expiresIn\":3601}",
            "{\"accessToken\":\"x\",\"tokenType\":\"Bearer\",\"expiresIn\":\"300\"}",
            "{\"accessToken\":\"x\",\"tokenType\":\"Bearer\"}",
            "not json", "null"};
        for (String body : bad) {
            backend.tokenBody = body;
            assertThat(clients().lookup("C-1", "t")).as(body).isEqualTo(CustomerLookup.Result.UNAVAILABLE);
        }
        backend.tokenBody = TOKEN_OK;
        backend.tokenStatus = 500;
        assertThat(clients().lookup("C-1", "t")).isEqualTo(CustomerLookup.Result.UNAVAILABLE);
    }

    @Test
    void reportsUnavailableWhenTheServerIsDown() {
        var clients = clients();
        backend.close();
        assertThat(clients.lookup("C-1", "t")).isEqualTo(CustomerLookup.Result.UNAVAILABLE);
    }

    // ---- risk assessment ----

    @Test
    void asksRiskWithOnlyTheFieldsItNeeds() {
        var response = clients().assess(request(), "trace-5");

        assertThat(response.decision()).isEqualTo(DecisionResponse.Decision.APPROVE);
        assertThat(response.transactionId()).isEqualTo("TX-1");
        assertThat(backend.authorization).isEqualTo("Bearer tok-1");
        assertThat(backend.trace).isEqualTo("trace-5");
        var sent = JSON.readTree(backend.riskRequestBody);
        assertThat(sent.path("transactionId").stringValue()).isEqualTo("TX-1");
        assertThat(sent.path("customerId").stringValue()).isEqualTo("C-1");
        assertThat(sent.path("features").path("V1").doubleValue()).isEqualTo(-1.0);
        assertThat(sent.has("amount")).isFalse();
        assertThat(sent.has("currency")).isFalse();
        assertThat(sent.has("timestamp")).isFalse();
    }

    @Test
    void acceptsAFallbackAnswerWithoutScores() {
        backend.riskBody = FALLBACK;
        var response = clients().assess(request(), "t");
        assertThat(response.reason()).isEqualTo(DecisionResponse.Reason.FALLBACK);
        assertThat(response.fraudProbability()).isNull();
    }

    @Test
    void mapsServerSideAndAuthorisationFailuresToRiskUnavailable() {
        for (int status : new int[] {500, 502, 503, 401, 403}) {
            backend.riskStatus = status;
            assertThatThrownBy(() -> clients().assess(request(), "t")).as("HTTP " + status)
                .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(RISK_UNAVAILABLE));
        }
    }

    @Test
    void mapsOtherUnexpectedStatusesAndBadBodiesToInvalidRiskResponse() {
        for (int status : new int[] {204, 400, 404, 422, 302}) {
            backend.riskStatus = status;
            backend.riskBody = status == 204 ? "" : "{}";
            assertThatThrownBy(() -> clients().assess(request(), "t")).as("HTTP " + status)
                .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(INVALID_RISK_RESPONSE));
        }
        backend.riskStatus = 200;
        var bad = new String[] {
            "not json", "{}", "[]",
            APPROVE.replace("TX-1", "OTHER"),
            APPROVE.replace("LOW_RISK", "HIGH_PROBABILITY"),
            APPROVE.replace("0.02", "1.5"),
            APPROVE.replace("APPROVE", "MAYBE")};
        for (String body : bad) {
            backend.riskBody = body;
            assertThatThrownBy(() -> clients().assess(request(), "t")).as(body)
                .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(INVALID_RISK_RESPONSE));
        }
    }

    @Test
    void givesUpWhenRiskIsTooSlow() {
        backend.riskDelayMillis = 1500;
        var clients = clients("secret-for-tests", Duration.ofSeconds(2), Duration.ofMillis(300));

        assertThatThrownBy(() -> clients.assess(request(), "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(RISK_UNAVAILABLE));
    }

    @Test
    void reportsRiskUnavailableWhenTheServerIsDown() {
        var clients = clients();
        backend.close();
        assertThatThrownBy(() -> clients.assess(request(), "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(RISK_UNAVAILABLE));
    }

    // ---- construction ----

    @Test
    void refusesUnsafeUrlsAndNonPositiveTimeouts() {
        URI token = URI.create("http://127.0.0.1:1/token");
        URI risk = URI.create("http://127.0.0.1:1/risk");
        String customers = "http://127.0.0.1:1/customers";
        Duration ok = Duration.ofSeconds(1);

        var badUrls = new String[] {"ftp://127.0.0.1/x", "file:///etc/passwd", "http://user:pass@127.0.0.1/x",
            "http://127.0.0.1/x?debug=1", "http://127.0.0.1/x#frag", "/relative/only"};
        for (String url : badUrls) {
            assertThatThrownBy(() -> new BackendClients(JSON, URI.create(url), customers, risk, "id", "s", ok, ok, ok))
                .as("token url " + url).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> new BackendClients(JSON, token, url, risk, "id", "s", ok, ok, ok))
                .as("customer url " + url).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> new BackendClients(JSON, token, customers, URI.create(url), "id", "s", ok, ok, ok))
                .as("risk url " + url).isInstanceOf(IllegalArgumentException.class);
        }
        for (Duration bad : new Duration[] {Duration.ZERO, Duration.ofSeconds(-1)}) {
            assertThatThrownBy(() -> new BackendClients(JSON, token, customers, risk, "id", "s", bad, ok, ok))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> new BackendClients(JSON, token, customers, risk, "id", "s", ok, bad, ok))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> new BackendClients(JSON, token, customers, risk, "id", "s", ok, ok, bad))
                .isInstanceOf(IllegalArgumentException.class);
        }
        new BackendClients(JSON, token, customers, risk, "id", "s", ok, ok, ok);
    }
}
