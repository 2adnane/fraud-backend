package ma.antifraud.audit;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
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
import java.sql.DriverManager;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Starts the real audit service (connected with the restricted audit_app role) against a real PostgreSQL:
 * access rules, filters, paging limits, history order, listener. RabbitMQ is not needed.
 * The journal is append-only, so the data is created once and never cleaned: every test uses its own ids.
 * Skipped automatically when Docker is not available.
 */
@Testcontainers(disabledWithoutDocker = true)
class AuditApiIntegrationTest {
    private static final String APP_PASSWORD = "audit-app-api-test-only";

    @Container
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static ConfigurableApplicationContext context;
    private static KeyPair signingKey;
    private static Path keyDirectory;
    private static String baseUrl;

    @BeforeAll
    static void start() throws Exception {
        try (var c = DriverManager.getConnection(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
             var s = c.createStatement()) {
            s.execute("CREATE ROLE audit_app LOGIN PASSWORD '" + APP_PASSWORD + "'");
            s.execute("GRANT CONNECT ON DATABASE " + postgres.getDatabaseName() + " TO audit_app");
        }
        Flyway.configure().dataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())
            .load().migrate();

        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        signingKey = generator.generateKeyPair();
        keyDirectory = Files.createTempDirectory("audit-test-keys");
        String pem = "-----BEGIN PUBLIC KEY-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(signingKey.getPublic().getEncoded())
            + "\n-----END PUBLIC KEY-----\n";
        Files.writeString(keyDirectory.resolve("k1.pem"), pem);

        context = new SpringApplicationBuilder(AuditApplication.class).run(
            "--server.port=0", "--server.address=127.0.0.1",
            "--spring.datasource.url=" + postgres.getJdbcUrl(),
            "--spring.datasource.username=audit_app", "--spring.datasource.password=" + APP_PASSWORD,
            "--spring.rabbitmq.username=guest", "--spring.rabbitmq.password=guest",
            "--spring.rabbitmq.listener.simple.auto-startup=false",
            "--auth.jwt.public-keys-dir=" + keyDirectory,
            "--logging.level.root=WARN", "--spring.main.banner-mode=off");
        baseUrl = "http://127.0.0.1:" + context.getEnvironment().getProperty("local.server.port");

        var audit = context.getBean(AuditEvents.class);
        audit.append(evaluated("T-API-A", "2026-12-01T10:00:00Z"));
        audit.append(review("T-API-A", "2026-12-01T11:00:00Z"));
        audit.append(evaluated("T-API-B", "2026-12-02T10:00:00Z"));
    }

    @AfterAll
    static void stop() throws Exception {
        if (context != null) context.close();
        if (keyDirectory != null) {
            try (var files = Files.list(keyDirectory)) { for (Path p : files.toList()) Files.deleteIfExists(p); }
            Files.deleteIfExists(keyDirectory);
        }
    }

    // ---------- helpers ----------

    private static ma.antifraud.consumers.EventEnvelope evaluated(String transaction, String at) {
        return new ma.antifraud.consumers.EventEnvelope(UUID.randomUUID(), "transaction.evaluated", Instant.parse(at), "trace-api",
            JSON.readTree("""
                {"transaction_id":"%s","decision":"APPROVE","reason":"LOW_RISK","probability":0.01,
                 "uncertainty":0.02,"model_version":"m-1","rules_version":1}""".formatted(transaction)));
    }

    private static ma.antifraud.consumers.EventEnvelope review(String transaction, String at) {
        return new ma.antifraud.consumers.EventEnvelope(UUID.randomUUID(), "review.completed", Instant.parse(at), "trace-api",
            JSON.readTree("""
                {"transaction_id":"%s","analyst_id":"42","case_id":7,"final_decision":"APPROVED","comment":"CUSTOMER_CONFIRMED"}"""
                .formatted(transaction)));
    }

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

    private static HttpResponse<String> get(String path, String authorization) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(baseUrl + path)).GET();
        if (authorization != null) builder.header("Authorization", authorization);
        return HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String admin() throws Exception { return "Bearer " + token("ADMIN"); }

    // ---------- access rules ----------

    @Test
    void auditIsForAdministratorsOnly() throws Exception {
        assertEquals(401, get("/api/v1/audit", null).statusCode());
        assertEquals(401, get("/api/v1/audit", "Bearer not-a-jwt").statusCode());
        assertEquals(403, get("/api/v1/audit", "Bearer " + token("ANALYST")).statusCode());
        assertEquals(403, get("/api/v1/audit", "Bearer " + token("SERVICE")).statusCode());
        assertEquals(200, get("/api/v1/audit", admin()).statusCode());
        assertEquals(403, get("/api/v1/audit/transactions/T-API-A", "Bearer " + token("ANALYST")).statusCode());
    }

    @Test
    void forgedExpiredOrWrongAudienceTokensAreRefused() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var other = generator.generateKeyPair();
        var valid = new Date(System.currentTimeMillis() + 300_000);
        assertEquals(401, get("/api/v1/audit", "Bearer " + token("ADMIN", other, "fraud-platform", valid)).statusCode());
        assertEquals(401, get("/api/v1/audit", "Bearer "
            + token("ADMIN", signingKey, "fraud-platform", new Date(System.currentTimeMillis() - 3_600_000))).statusCode());
        assertEquals(401, get("/api/v1/audit", "Bearer " + token("ADMIN", signingKey, "another-app", valid)).statusCode());
    }

    @Test
    void unknownPathsAreDeniedAndHealthIsPublic() throws Exception {
        assertEquals(403, get("/api/v1/other", admin()).statusCode());
        assertEquals(200, get("/actuator/health", null).statusCode());
    }

    // ---------- reading the journal ----------

    @Test
    void entriesHaveTheContractShapeAndNoSensitiveData() throws Exception {
        var response = get("/api/v1/audit?transactionId=T-API-B", admin());
        assertEquals(200, response.statusCode());
        String body = response.body();
        for (String field : new String[]{"\"id\"", "\"eventId\"", "\"occurredAt\"", "\"recordedAt\"", "\"actorType\":\"SERVICE\"",
                "\"actor\":\"risk-management-service\"", "\"action\":\"TRANSACTION_EVALUATED\"", "\"transactionId\":\"T-API-B\"",
                "\"details\"", "\"totalElements\":1"}) {
            assertTrue(body.contains(field), field + " missing in " + body);
        }
        assertFalse(body.contains("card_number"));
    }

    @Test
    void filtersByActionAndByInterval() throws Exception {
        String byAction = get("/api/v1/audit?transactionId=T-API-A&action=REVIEW_COMPLETED", admin()).body();
        assertTrue(byAction.contains("\"totalElements\":1"), byAction);
        assertTrue(byAction.contains("REVIEW_COMPLETED"));
        String inside = get("/api/v1/audit?transactionId=T-API-A&from=2026-12-01T10:30:00Z&to=2026-12-01T12:00:00Z", admin()).body();
        assertTrue(inside.contains("\"totalElements\":1"), inside);
        String outside = get("/api/v1/audit?transactionId=T-API-A&from=2026-12-03T00:00:00Z", admin()).body();
        assertTrue(outside.contains("\"totalElements\":0"), outside);
    }

    @Test
    void pagingWorksAndNewestEntriesComeFirst() throws Exception {
        String first = get("/api/v1/audit?transactionId=T-API-A&size=1&page=0", admin()).body();
        assertTrue(first.contains("\"totalElements\":2"), first);
        assertTrue(first.contains("\"totalPages\":2"), first);
        assertTrue(first.contains("REVIEW_COMPLETED"), "newest first: " + first);
        String second = get("/api/v1/audit?transactionId=T-API-A&size=1&page=1", admin()).body();
        assertTrue(second.contains("TRANSACTION_EVALUATED"), second);
    }

    @Test
    void historyOfATransactionIsChronological() throws Exception {
        var response = get("/api/v1/audit/transactions/T-API-A", admin());
        assertEquals(200, response.statusCode());
        String body = response.body();
        assertTrue(body.indexOf("TRANSACTION_EVALUATED") >= 0 && body.indexOf("REVIEW_COMPLETED") > body.indexOf("TRANSACTION_EVALUATED"), body);
        assertEquals(404, get("/api/v1/audit/transactions/T-UNKNOWN", admin()).statusCode());
    }

    @Test
    void invalidQueriesAreRefusedWith400() throws Exception {
        String admin = admin();
        assertEquals(400, get("/api/v1/audit?size=101", admin).statusCode());
        assertEquals(400, get("/api/v1/audit?size=0", admin).statusCode());
        assertEquals(400, get("/api/v1/audit?page=-1", admin).statusCode());
        assertEquals(400, get("/api/v1/audit?action=NOPE", admin).statusCode());
        assertEquals(400, get("/api/v1/audit?from=2026-12-05T00:00:00Z&to=2026-12-01T00:00:00Z", admin).statusCode());
        assertEquals(400, get("/api/v1/audit?from=yesterday", admin).statusCode());
    }

    // ---------- RabbitMQ listener (called directly) ----------

    private static Message message(String routingKey, String payload) {
        var properties = new MessageProperties();
        properties.setReceivedRoutingKey(routingKey);
        String body = """
            {"schema_version":1,"type":"%s","event_id":"%s","trace_id":"trace-listener","occurred_at":"2026-12-03T10:00:00Z","payload":%s}"""
            .formatted(routingKey, UUID.randomUUID(), payload);
        return new Message(body.getBytes(StandardCharsets.UTF_8), properties);
    }

    @Test
    void theListenerStoresValidEventsAndRejectsInvalidOnesWithoutRetry() {
        var audit = context.getBean(AuditEvents.class);
        var db = context.getBean(JdbcTemplate.class);
        audit.receive(message("user.locked", "{\"user_id\":77,\"failed_attempts\":5}"));
        assertEquals(1, db.queryForObject("SELECT count(*) FROM audit_log WHERE action = 'USER_LOCKED' AND details_json->>'user_id' = '77'", Integer.class));
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> audit.receive(message("user.locked", "{\"user_id\":0,\"failed_attempts\":5}")));
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> audit.receive(message("unknown.type", "{}")));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM audit_log WHERE details_json->>'user_id' = '0'", Integer.class));
    }
}
