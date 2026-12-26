package ma.antifraud.consumers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageProperties;
import tools.jackson.databind.json.JsonMapper;

/** Strict reading of the event envelope shared by every consumer: anything doubtful is rejected, never retried. */
class EventEnvelopeTest {
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String ID = "3f2b8c1e-5d4a-4e7b-9a10-2c6d8e9f0a1b";
    static final String TYPE = "transaction.evaluated";
    static final String PAYLOAD = "{\"transaction_id\":\"TX-1\"}";

    static String q(String value) { return "\"" + value + "\""; }

    /** Builds an envelope as JSON; a null argument leaves the field out. Values are raw JSON fragments. */
    static String body(String version, String type, String id, String trace, String at, String payload) {
        var parts = new ArrayList<String>();
        if (version != null) parts.add("\"schema_version\":" + version);
        if (type != null) parts.add("\"type\":" + type);
        if (id != null) parts.add("\"event_id\":" + id);
        if (trace != null) parts.add("\"trace_id\":" + trace);
        if (at != null) parts.add("\"occurred_at\":" + at);
        if (payload != null) parts.add("\"payload\":" + payload);
        return "{" + String.join(",", parts) + "}";
    }

    static String valid() { return body("1", q(TYPE), q(ID), q("trace-1"), q("2026-12-01T10:00:00Z"), PAYLOAD); }

    static Message message(String body, String routingKey) {
        var props = new MessageProperties();
        props.setReceivedRoutingKey(routingKey);
        return new Message(body.getBytes(StandardCharsets.UTF_8), props);
    }

    static EventEnvelope read(String body) { return EventEnvelope.read(message(body, TYPE), JSON); }

    static EventEnvelope withPayload(String payload) {
        return read(body("1", q(TYPE), q(ID), q("trace-1"), q("2026-12-01T10:00:00Z"), payload));
    }

    @Test
    void readsAValidEvent() {
        var event = read(valid());
        assertThat(event.id()).isEqualTo(UUID.fromString(ID));
        assertThat(event.type()).isEqualTo(TYPE);
        assertThat(event.occurredAt()).isEqualTo(Instant.parse("2026-12-01T10:00:00Z"));
        assertThat(event.traceId()).isEqualTo("trace-1");
        assertThat(event.payload().path("transaction_id").stringValue()).isEqualTo("TX-1");
    }

    @Test
    void acceptsAnUpperCaseUuid() {
        var event = read(body("1", q(TYPE), q(ID.toUpperCase()), q("trace-1"), q("2026-12-01T10:00:00Z"), PAYLOAD));
        assertThat(event.id()).isEqualTo(UUID.fromString(ID));
    }

    @Test
    void rejectsEveryMalformedEnvelopeWithoutRequeue() {
        var at = q("2026-12-01T10:00:00Z");
        var cases = new LinkedHashMap<String, String>();
        cases.put("schema_version 2", body("2", q(TYPE), q(ID), q("t-1"), at, PAYLOAD));
        cases.put("schema_version as text", body(q("1"), q(TYPE), q(ID), q("t-1"), at, PAYLOAD));
        cases.put("schema_version decimal", body("1.0", q(TYPE), q(ID), q("t-1"), at, PAYLOAD));
        cases.put("schema_version missing", body(null, q(TYPE), q(ID), q("t-1"), at, PAYLOAD));
        cases.put("payload is an array", body("1", q(TYPE), q(ID), q("t-1"), at, "[]"));
        cases.put("payload missing", body("1", q(TYPE), q(ID), q("t-1"), at, null));
        cases.put("type missing", body("1", null, q(ID), q("t-1"), at, PAYLOAD));
        cases.put("type blank", body("1", q(" "), q(ID), q("t-1"), at, PAYLOAD));
        cases.put("event_id missing", body("1", q(TYPE), null, q("t-1"), at, PAYLOAD));
        cases.put("event_id not a uuid", body("1", q(TYPE), q("not-a-uuid"), q("t-1"), at, PAYLOAD));
        cases.put("event_id not canonical", body("1", q(TYPE), q("1-1-1-1-1"), q("t-1"), at, PAYLOAD));
        cases.put("trace_id missing", body("1", q(TYPE), q(ID), null, at, PAYLOAD));
        cases.put("trace_id with a space", body("1", q(TYPE), q(ID), q("bad trace"), at, PAYLOAD));
        cases.put("trace_id with a newline", body("1", q(TYPE), q(ID), q("bad\\ntrace"), at, PAYLOAD));
        cases.put("trace_id too long", body("1", q(TYPE), q(ID), q("a".repeat(65)), at, PAYLOAD));
        cases.put("occurred_at not a date", body("1", q(TYPE), q(ID), q("t-1"), q("yesterday"), PAYLOAD));
        cases.put("occurred_at is a number", body("1", q(TYPE), q(ID), q("t-1"), "123", PAYLOAD));
        cases.put("occurred_at missing", body("1", q(TYPE), q(ID), q("t-1"), null, PAYLOAD));
        cases.put("broken json", "{not json");
        cases.put("empty body", "");
        cases.put("json array", "[1,2,3]");
        cases.forEach((name, body) -> assertThatThrownBy(() -> read(body))
            .as(name).isInstanceOf(AmqpRejectAndDontRequeueException.class));
    }

    @Test
    void rejectsAnEventWhoseTypeDiffersFromTheRoutingKey() {
        assertThatThrownBy(() -> EventEnvelope.read(message(valid(), "transaction.reviewed"), JSON))
            .isInstanceOf(AmqpRejectAndDontRequeueException.class);
        assertThatThrownBy(() -> EventEnvelope.read(message(valid(), null), JSON))
            .isInstanceOf(AmqpRejectAndDontRequeueException.class);
    }

    @Test
    void transactionIdIsBoundedAndHasNoWhitespaceOrControlCharacters() {
        assertThat(withPayload("{\"transaction_id\":\"TX-1\"}").transactionId()).isEqualTo("TX-1");
        assertThat(withPayload("{\"transaction_id\":\"" + "x".repeat(100) + "\"}").transactionId()).hasSize(100);

        var bad = new LinkedHashMap<String, String>();
        bad.put("101 characters", "{\"transaction_id\":\"" + "x".repeat(101) + "\"}");
        bad.put("space inside", "{\"transaction_id\":\"TX 1\"}");
        bad.put("newline inside", "{\"transaction_id\":\"TX\\n1\"}");
        bad.put("tab inside", "{\"transaction_id\":\"TX\\t1\"}");
        bad.put("control character", "{\"transaction_id\":\"TX\\u0001\"}");
        bad.put("blank", "{\"transaction_id\":\"  \"}");
        bad.put("missing", "{}");
        bad.put("number", "{\"transaction_id\":42}");
        bad.forEach((name, payload) -> assertThatThrownBy(() -> withPayload(payload).transactionId())
            .as(name).isInstanceOf(AmqpRejectAndDontRequeueException.class));
    }

    @Test
    void choiceAcceptsOnlyTheListedValues() {
        var event = withPayload("{\"decision\":\"BLOCK\"}");
        assertThat(event.choice("decision", "APPROVE", "REVIEW", "BLOCK")).isEqualTo("BLOCK");
        assertThatThrownBy(() -> event.choice("decision", "APPROVE", "REVIEW"))
            .isInstanceOf(AmqpRejectAndDontRequeueException.class);
        assertThatThrownBy(() -> event.choice("missing", "BLOCK"))
            .isInstanceOf(AmqpRejectAndDontRequeueException.class);
    }

    @Test
    void positiveAcceptsOnlyIntegersFromOneUp() {
        assertThat(withPayload("{\"n\":5}").positive("n")).isEqualTo(5);
        assertThat(withPayload("{\"n\":1}").positive("n")).isEqualTo(1);

        var bad = new LinkedHashMap<String, String>();
        bad.put("zero", "{\"n\":0}");
        bad.put("negative", "{\"n\":-1}");
        bad.put("decimal", "{\"n\":1.5}");
        bad.put("text", "{\"n\":\"5\"}");
        bad.put("larger than a long", "{\"n\":99999999999999999999}");
        bad.put("missing", "{}");
        bad.forEach((name, payload) -> assertThatThrownBy(() -> withPayload(payload).positive("n"))
            .as(name).isInstanceOf(AmqpRejectAndDontRequeueException.class));
    }
}
