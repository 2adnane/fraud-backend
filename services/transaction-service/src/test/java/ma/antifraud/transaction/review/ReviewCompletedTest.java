package ma.antifraud.transaction.review;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/** The review.completed event comes from another team's service: it is read strictly and never trusted. */
class ReviewCompletedTest {
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String ID = "3f2b8c1e-5d4a-4e7b-9a10-2c6d8e9f0a1b";

    static String q(String value) { return "\"" + value + "\""; }

    static String event(String type, String version, String id, String at, String trace, String payload) {
        return "{\"type\":" + type + ",\"schema_version\":" + version + ",\"event_id\":" + id
            + ",\"occurred_at\":" + at + ",\"trace_id\":" + trace + ",\"payload\":" + payload + "}";
    }

    static String payload(String transactionId, String caseId, String decision) {
        return "{\"transaction_id\":" + transactionId + ",\"case_id\":" + caseId + ",\"final_decision\":" + decision + "}";
    }

    static String valid() {
        return event(q("review.completed"), "1", q(ID), q("2026-12-01T10:00:00Z"), q("trace-1"),
            payload(q("TX-1"), "7", q("APPROVED")));
    }

    static ReviewCompleted decode(String body) { return ReviewCompleted.decode(body.getBytes(StandardCharsets.UTF_8), JSON); }

    static ReviewCompleted completed(String transactionId, long caseId, String decision) {
        return new ReviewCompleted(UUID.fromString(ID), transactionId, caseId, decision,
            Instant.parse("2026-12-01T10:00:00Z"), "trace-1");
    }

    @Test
    void readsAValidEvent() {
        var event = decode(valid());
        assertThat(event.eventId()).isEqualTo(UUID.fromString(ID));
        assertThat(event.transactionId()).isEqualTo("TX-1");
        assertThat(event.caseId()).isEqualTo(7);
        assertThat(event.finalDecision()).isEqualTo("APPROVED");
        assertThat(event.occurredAt()).isEqualTo(Instant.parse("2026-12-01T10:00:00Z"));
        assertThat(event.traceId()).isEqualTo("trace-1");
    }

    @Test
    void acceptsBothFinalDecisionsAndIgnoresUnknownFields() {
        assertThat(decode(valid().replace("APPROVED", "REJECTED")).finalDecision()).isEqualTo("REJECTED");
        var withExtras = valid().replace("\"payload\":{", "\"extra\":{\"x\":1},\"payload\":{\"comment\":\"free text\",");
        assertThat(decode(withExtras).transactionId()).isEqualTo("TX-1");
    }

    @Test
    void rejectsEveryMalformedOrHostileEvent() {
        var at = q("2026-12-01T10:00:00Z");
        var ok = payload(q("TX-1"), "7", q("APPROVED"));
        var cases = new LinkedHashMap<String, String>();
        cases.put("wrong type", event(q("review.started"), "1", q(ID), at, q("t-1"), ok));
        cases.put("type missing", valid().replace("\"type\":\"review.completed\",", ""));
        cases.put("schema_version 2", event(q("review.completed"), "2", q(ID), at, q("t-1"), ok));
        cases.put("schema_version text", event(q("review.completed"), q("1"), q(ID), at, q("t-1"), ok));
        cases.put("schema_version decimal", event(q("review.completed"), "1.0", q(ID), at, q("t-1"), ok));
        cases.put("event_id not a uuid", event(q("review.completed"), "1", q("nope"), at, q("t-1"), ok));
        cases.put("event_id not canonical", event(q("review.completed"), "1", q("1-1-1-1-1"), at, q("t-1"), ok));
        cases.put("event_id number", event(q("review.completed"), "1", "5", at, q("t-1"), ok));
        cases.put("occurred_at not a date", event(q("review.completed"), "1", q(ID), q("soon"), q("t-1"), ok));
        cases.put("occurred_at year 10000", event(q("review.completed"), "1", q(ID), q("+10000-01-01T00:00:00Z"), q("t-1"), ok));
        cases.put("trace with space", event(q("review.completed"), "1", q(ID), at, q("bad trace"), ok));
        cases.put("trace too long", event(q("review.completed"), "1", q(ID), at, q("a".repeat(65)), ok));
        cases.put("trace missing", valid().replace("\"trace_id\":\"trace-1\",", ""));
        cases.put("case_id text", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("TX-1"), q("7"), q("APPROVED"))));
        cases.put("case_id decimal", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("TX-1"), "7.5", q("APPROVED"))));
        cases.put("case_id zero", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("TX-1"), "0", q("APPROVED"))));
        cases.put("case_id negative", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("TX-1"), "-3", q("APPROVED"))));
        cases.put("case_id beyond long", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("TX-1"), "99999999999999999999", q("APPROVED"))));
        cases.put("decision unknown", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("TX-1"), "7", q("MAYBE"))));
        cases.put("decision lower case", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("TX-1"), "7", q("approved"))));
        cases.put("transaction blank", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q(" "), "7", q("APPROVED"))));
        cases.put("transaction too long", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("x".repeat(101)), "7", q("APPROVED"))));
        cases.put("transaction control char", event(q("review.completed"), "1", q(ID), at, q("t-1"), payload(q("TX\\u0001"), "7", q("APPROVED"))));
        cases.put("transaction missing", event(q("review.completed"), "1", q(ID), at, q("t-1"), "{\"case_id\":7,\"final_decision\":\"APPROVED\"}"));
        cases.put("payload missing", valid().replaceAll(",\"payload\":.*\\}$", "}"));
        cases.put("root is an array", "[]");
        cases.put("broken json", "{not json");
        cases.forEach((name, body) -> assertThatThrownBy(() -> decode(body)).as(name)
            .isInstanceOf(InvalidReviewEventException.class));
    }

    @Test
    void rejectsAnEmptyOrOversizedBody() {
        assertThatThrownBy(() -> ReviewCompleted.decode(new byte[0], JSON)).isInstanceOf(InvalidReviewEventException.class);
        assertThatThrownBy(() -> ReviewCompleted.decode(new byte[65537], JSON)).isInstanceOf(InvalidReviewEventException.class);
    }

    @Test
    void errorMessagesNeverContainTheOriginalPayload() {
        var secret = "SECRET-CARD-4111111111111111";
        var body = event(q("review.completed"), "1", q(ID), q("2026-12-01T10:00:00Z"), q("t-1"),
            payload(q(secret), "7", q("MAYBE")));
        assertThatThrownBy(() -> decode(body)).isInstanceOf(InvalidReviewEventException.class)
            .hasMessageNotContaining(secret);
    }

    @Test
    void fingerprintIdentifiesTheBusinessContentOnly() {
        var base = completed("TX-1", 7, "APPROVED");
        var otherTrace = new ReviewCompleted(base.eventId(), "TX-1", 7, "APPROVED", base.occurredAt(), "another-trace");

        assertThat(base.fingerprint()).matches("[0-9a-f]{64}").isEqualTo(otherTrace.fingerprint());
        assertThat(base.fingerprint()).isNotEqualTo(completed("TX-2", 7, "APPROVED").fingerprint());
        assertThat(base.fingerprint()).isNotEqualTo(completed("TX-1", 8, "APPROVED").fingerprint());
        assertThat(base.fingerprint()).isNotEqualTo(completed("TX-1", 7, "REJECTED").fingerprint());
        var later = new ReviewCompleted(base.eventId(), "TX-1", 7, "APPROVED", base.occurredAt().plusSeconds(1), "trace-1");
        assertThat(base.fingerprint()).isNotEqualTo(later.fingerprint());
    }

    @Test
    void fingerprintCannotBeConfusedByTransactionIdsThatLookLikeOtherFields() {
        // "A:1" + case 2 versus "A" + case "1:2"-style ambiguity is prevented by the length prefix.
        assertThat(completed("A:1", 2, "APPROVED").fingerprint())
            .isNotEqualTo(completed("A", 12, "APPROVED").fingerprint());
    }

    @Test
    void theConstructorAppliesTheSameRulesAsTheDecoder() {
        var at = Instant.parse("2026-12-01T10:00:00Z");
        var id = UUID.fromString(ID);
        assertThatThrownBy(() -> new ReviewCompleted(null, "TX-1", 1, "APPROVED", at, "t")).isInstanceOf(InvalidReviewEventException.class);
        assertThatThrownBy(() -> new ReviewCompleted(id, "TX-1", 1, "APPROVED", null, "t")).isInstanceOf(InvalidReviewEventException.class);
        assertThatThrownBy(() -> new ReviewCompleted(id, null, 1, "APPROVED", at, "t")).isInstanceOf(InvalidReviewEventException.class);
        assertThatThrownBy(() -> new ReviewCompleted(id, "TX-1", 1, null, at, "t")).isInstanceOf(InvalidReviewEventException.class);
        assertThatThrownBy(() -> new ReviewCompleted(id, "TX-1", 1, "APPROVED", at, null)).isInstanceOf(InvalidReviewEventException.class);
        assertThatThrownBy(() -> new ReviewCompleted(id, "TX-1", 1, "APPROVED", Instant.parse("0000-12-31T23:59:59Z"), "t"))
            .isInstanceOf(InvalidReviewEventException.class);
        assertThat(new ReviewCompleted(id, "TX-1", Long.MAX_VALUE, "REJECTED", at, "t").caseId()).isEqualTo(Long.MAX_VALUE);
    }
}
