package ma.antifraud.notification;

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
import java.util.Base64;
import java.util.Date;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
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
import static org.junit.jupiter.api.Assertions.*;

/**
 * Starts the real service against a real PostgreSQL (Docker): security rules, webhook secret,
 * idempotence, read/unread, retention. RabbitMQ is not needed: the listener container is not started
 * and the listener method is called directly. Skipped automatically when Docker is not available.
 */
@Testcontainers(disabledWithoutDocker = true)
class NotificationIntegrationTest {
    private static final String WEBHOOK_SECRET = "webhook-test-secret-only";

    @Container
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    private static ConfigurableApplicationContext context;
    private static KeyPair signingKey;
    private static Path keyDirectory;
    private static String baseUrl;
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private JdbcTemplate db;
    private NotificationService service;

    @BeforeAll
    static void start() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        signingKey = generator.generateKeyPair();
        keyDirectory = Files.createTempDirectory("notification-test-keys");
        String pem = "-----BEGIN PUBLIC KEY-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(signingKey.getPublic().getEncoded())
            + "\n-----END PUBLIC KEY-----\n";
        Files.writeString(keyDirectory.resolve("k1.pem"), pem);
        context = new SpringApplicationBuilder(NotificationApplication.class).run(
            "--server.port=0", "--server.address=127.0.0.1",
            "--spring.datasource.url=" + postgres.getJdbcUrl(),
            "--spring.datasource.username=" + postgres.getUsername(),
            "--spring.datasource.password=" + postgres.getPassword(),
            "--spring.rabbitmq.username=guest", "--spring.rabbitmq.password=guest",
            "--spring.rabbitmq.listener.simple.auto-startup=false",
            "--auth.jwt.public-keys-dir=" + keyDirectory,
            "--ALERT_WEBHOOK_TOKEN=" + WEBHOOK_SECRET, "--RETENTION_DAYS=1",
            "--logging.level.root=WARN", "--spring.main.banner-mode=off");
        baseUrl = "http://127.0.0.1:" + context.getEnvironment().getProperty("local.server.port");
    }

    @AfterAll
    static void stop() throws Exception {
        if (context != null) context.close();
        if (keyDirectory != null) {
            try (var files = Files.list(keyDirectory)) { for (Path p : files.toList()) Files.deleteIfExists(p); }
            Files.deleteIfExists(keyDirectory);
        }
    }

    @BeforeEach
    void clean() {
        db = context.getBean(JdbcTemplate.class);
        service = context.getBean(NotificationService.class);
        db.update("TRUNCATE notifications, notification_receipts");
    }

    // ---------- helpers ----------

    private static String token(String role) throws Exception {
        return token(role, signingKey, "fraud-platform", new Date(System.currentTimeMillis() + 300_000));
    }

    private static String token(String role, KeyPair key, String audience, Date expires) throws Exception {
        var claims = new JWTClaimsSet.Builder().issuer("fraud-auth").subject("42").audience(audience)
            .claim("role", role).issueTime(new Date()).expirationTime(expires).build();
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims);
        jwt.sign(new RSASSASigner((RSAPrivateKey) key.getPrivate()));
        return jwt.serialize();
    }

    private static HttpResponse<String> call(String method, String path, String authorization, String body) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(baseUrl + path));
        if (authorization != null) builder.header("Authorization", authorization);
        if (body != null) builder.header("Content-Type", "application/json");
        builder.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String bearer(String jwt) { return "Bearer " + jwt; }

    private NotificationService.Draft block(UUID id, String transaction) {
        return new NotificationService.Draft(id, NotificationService.Type.BLOCK, transaction, null,
            "Transaction " + transaction + " blocked (HIGH_PROBABILITY)");
    }

    private static final String ALERT = """
        {"alerts":[{"status":"firing","fingerprint":"fp-1","startsAt":"2026-12-01T10:00:00Z",
        "labels":{"alertname":"HighErrorRate"},"annotations":{"summary":"Errors high, call ops@corp.com"}}]}""";

    // ---------- security of the API ----------

    @Test
    void listNeedsAValidToken() throws Exception {
        assertEquals(401, call("GET", "/api/v1/notifications", null, null).statusCode());
        assertEquals(401, call("GET", "/api/v1/notifications", bearer("not-a-jwt"), null).statusCode());
    }

    @Test
    void analystAndAdminCanReadButOtherRolesCannot() throws Exception {
        assertEquals(200, call("GET", "/api/v1/notifications", bearer(token("ANALYST")), null).statusCode());
        assertEquals(200, call("GET", "/api/v1/notifications", bearer(token("ADMIN")), null).statusCode());
        assertEquals(403, call("GET", "/api/v1/notifications", bearer(token("SERVICE")), null).statusCode());
    }

    @Test
    void forgedExpiredOrWrongAudienceTokensAreRefused() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var other = generator.generateKeyPair();
        var valid = new Date(System.currentTimeMillis() + 300_000);
        assertEquals(401, call("GET", "/api/v1/notifications",
            bearer(token("ADMIN", other, "fraud-platform", valid)), null).statusCode(), "wrong signature");
        assertEquals(401, call("GET", "/api/v1/notifications",
            bearer(token("ADMIN", signingKey, "fraud-platform", new Date(System.currentTimeMillis() - 3_600_000))), null).statusCode(), "expired");
        assertEquals(401, call("GET", "/api/v1/notifications",
            bearer(token("ADMIN", signingKey, "another-app", valid)), null).statusCode(), "wrong audience");
    }

    @Test
    void unknownPathsAreDeniedEvenForAdmin() throws Exception {
        assertEquals(403, call("GET", "/api/v1/other", bearer(token("ADMIN")), null).statusCode());
    }

    @Test
    void invalidPagingAndFiltersAreRefusedWith400() throws Exception {
        String admin = bearer(token("ADMIN"));
        assertEquals(400, call("GET", "/api/v1/notifications?size=101", admin, null).statusCode());
        assertEquals(400, call("GET", "/api/v1/notifications?size=0", admin, null).statusCode());
        assertEquals(400, call("GET", "/api/v1/notifications?page=-1", admin, null).statusCode());
        assertEquals(400, call("GET", "/api/v1/notifications?type=NOPE", admin, null).statusCode());
    }

    // ---------- read / unread ----------

    @Test
    void unreadCountAndMarkAsRead() throws Exception {
        String analyst = bearer(token("ANALYST"));
        service.deliver(block(UUID.randomUUID(), "T-1"));
        assertTrue(call("GET", "/api/v1/notifications/unread-count", analyst, null).body().contains("\"count\":1"));
        long id = db.queryForObject("SELECT id FROM notifications", Long.class);
        var read = call("PATCH", "/api/v1/notifications/" + id + "/read", analyst, null);
        assertEquals(200, read.statusCode());
        assertTrue(read.body().contains("\"read\":true"));
        assertTrue(call("GET", "/api/v1/notifications/unread-count", analyst, null).body().contains("\"count\":0"));
        assertEquals(404, call("PATCH", "/api/v1/notifications/999999/read", analyst, null).statusCode());
    }

    // ---------- Alertmanager webhook ----------

    @Test
    void webhookRefusesRequestsWithoutTheSharedSecret() throws Exception {
        assertEquals(401, call("POST", "/internal/alerts", null, ALERT).statusCode());
        assertEquals(401, call("POST", "/internal/alerts", "Bearer wrong-secret", ALERT).statusCode());
        assertEquals(401, call("POST", "/internal/alerts", bearer(token("ADMIN")), ALERT).statusCode(),
            "a user token must not open the machine webhook");
        assertEquals(0, db.queryForObject("SELECT count(*) FROM notifications", Integer.class));
    }

    @Test
    void webhookStoresAFiringAlertOnlyOnceAndRedactsEmails() throws Exception {
        assertEquals(204, call("POST", "/internal/alerts", bearer(WEBHOOK_SECRET), ALERT).statusCode());
        assertEquals(204, call("POST", "/internal/alerts", bearer(WEBHOOK_SECRET), ALERT).statusCode());
        assertEquals(1, db.queryForObject("SELECT count(*) FROM notifications WHERE type = 'SYSTEM'", Integer.class));
        String message = db.queryForObject("SELECT message FROM notifications", String.class);
        assertFalse(message.contains("ops@corp.com"));
        assertTrue(message.contains("[redacted]"));
    }

    @Test
    void webhookRefusesInvalidAlertsWith400() throws Exception {
        String bad = ALERT.replace("fp-1", "bad fingerprint!");
        assertEquals(400, call("POST", "/internal/alerts", bearer(WEBHOOK_SECRET), bad).statusCode());
        assertEquals(0, db.queryForObject("SELECT count(*) FROM notifications", Integer.class));
    }

    // ---------- delivery and retention ----------

    @Test
    void sameEventDeliveredTwiceCreatesOneNotificationMarkedSent() {
        var id = UUID.randomUUID();
        assertEquals(NotificationService.Outcome.DONE, service.deliver(block(id, "T-2")));
        assertEquals(NotificationService.Outcome.DONE, service.deliver(block(id, "T-2")));
        assertEquals(1, db.queryForObject("SELECT count(*) FROM notifications", Integer.class));
        assertEquals("SENT", db.queryForObject("SELECT status FROM notifications", String.class));
        assertEquals(1, db.queryForObject("SELECT attempts FROM notifications", Integer.class));
    }

    @Test
    void purgeRemovesOnlyOldReadNotificationsAndAPurgedEventIsNeverRecreated() {
        var oldRead = UUID.randomUUID();
        var recentRead = UUID.randomUUID();
        var unread = UUID.randomUUID();
        service.deliver(block(oldRead, "T-old"));
        service.deliver(block(recentRead, "T-recent"));
        service.deliver(block(unread, "T-unread"));
        db.update("UPDATE notifications SET is_read = true, read_at = now() - interval '2 days' WHERE event_id = ?", oldRead);
        db.update("UPDATE notifications SET is_read = true, read_at = now() WHERE event_id = ?", recentRead);
        service.purgeRead();
        assertEquals(2, db.queryForObject("SELECT count(*) FROM notifications", Integer.class));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM notifications WHERE event_id = ?", Integer.class, oldRead));
        assertEquals(3, db.queryForObject("SELECT count(*) FROM notification_receipts", Integer.class));
        service.deliver(block(oldRead, "T-old"));
        assertEquals(2, db.queryForObject("SELECT count(*) FROM notifications", Integer.class),
            "a redelivered old event must not come back after retention");
    }

    // ---------- RabbitMQ listener (called directly) ----------

    private static Message message(String routingKey, String payload) {
        var properties = new MessageProperties();
        properties.setReceivedRoutingKey(routingKey);
        String body = """
            {"schema_version":1,"type":"%s","event_id":"%s","trace_id":"trace-notif","occurred_at":"2026-12-01T10:00:00Z","payload":%s}"""
            .formatted(routingKey, UUID.randomUUID(), payload);
        return new Message(body.getBytes(StandardCharsets.UTF_8), properties);
    }

    @Test
    void aBlockedTransactionEventCreatesABlockNotification() {
        service.receive(message("transaction.blocked", "{\"transaction_id\":\"T-9\",\"reason\":\"HIGH_PROBABILITY\"}"));
        assertEquals("BLOCK", db.queryForObject("SELECT type FROM notifications", String.class));
        assertEquals("T-9", db.queryForObject("SELECT transaction_id FROM notifications", String.class));
    }

    @Test
    void aReviewEventNeedsACaseId() {
        service.receive(message("transaction.review",
            "{\"transaction_id\":\"T-10\",\"reason\":\"HIGH_UNCERTAINTY\",\"case_id\":12}"));
        assertEquals(12L, db.queryForObject("SELECT case_id FROM notifications", Long.class));
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> service.receive(message("transaction.review",
            "{\"transaction_id\":\"T-11\",\"reason\":\"HIGH_UNCERTAINTY\"}")));
    }

    @Test
    void invalidOrUnknownEventsAreRejectedWithoutRetryAndStoreNothing() {
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> service.receive(message("transaction.approved",
            "{\"transaction_id\":\"T-12\",\"reason\":\"HIGH_PROBABILITY\"}")));
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> service.receive(message("transaction.blocked",
            "{\"transaction_id\":\"T-13\",\"reason\":\"LOW_RISK\"}")));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM notifications", Integer.class));
    }
}
