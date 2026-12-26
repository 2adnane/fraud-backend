package ma.antifraud.transaction.evaluation;

import static ma.antifraud.transaction.evaluation.DecisionResponse.Decision.APPROVE;
import static ma.antifraud.transaction.evaluation.DecisionResponse.Decision.BLOCK;
import static ma.antifraud.transaction.evaluation.DecisionResponse.Decision.REVIEW;
import static ma.antifraud.transaction.evaluation.DecisionResponse.Reason.FALLBACK;
import static ma.antifraud.transaction.evaluation.DecisionResponse.Reason.HIGH_PROBABILITY;
import static ma.antifraud.transaction.evaluation.DecisionResponse.Reason.HIGH_UNCERTAINTY;
import static ma.antifraud.transaction.evaluation.DecisionResponse.Reason.LOW_RISK;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/** Value objects at the edge of the transaction service: they must refuse anything inconsistent. */
class EvaluationModelTest {
    static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");

    static EvaluationRequest request(String id, String customer, String amount, String currency,
            Instant timestamp, Map<String, Double> features) {
        return new EvaluationRequest(id, customer, amount == null ? null : new BigDecimal(amount), currency, timestamp, features);
    }

    static EvaluationRequest valid() { return request("TX-1", "C-1", "42", "MAD", NOW, Map.of("V1", -1.0)); }

    // ---- EvaluationRequest ----

    @Test
    void acceptsAValidRequestAndNormalisesTheAmountToFourDecimals() {
        var request = valid();
        assertThat(request.amount()).isEqualByComparingTo("42").hasScaleOf(4);
        assertThat(request.features()).containsEntry("V1", -1.0);
    }

    @Test
    void copiesTheFeaturesSoLaterChangesAreIgnored() {
        var features = new HashMap<String, Double>();
        features.put("V1", 1.0);
        var request = request("TX-1", "C-1", "42", "MAD", NOW, features);
        features.put("V2", 2.0);
        assertThat(request.features()).containsOnlyKeys("V1");
        assertThatThrownBy(() -> request.features().put("V3", 3.0)).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void refusesBadIdentifiers() {
        var features = Map.of("V1", 1.0);
        var badIds = new String[] {null, "", "  ", "TX 1", "TX\n1", "TX\t1", "TX\u0001", "x".repeat(101)};
        for (String id : badIds) {
            assertThatThrownBy(() -> request(id, "C-1", "42", "MAD", NOW, features)).as("transaction id " + id)
                .isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(request("x".repeat(100), "C-1", "42", "MAD", NOW, features).transactionId()).hasSize(100);
        assertThatThrownBy(() -> request("TX-1", "x".repeat(31), "42", "MAD", NOW, features))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> request("TX-1", null, "42", "MAD", NOW, features))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void refusesBadAmounts() {
        var features = Map.of("V1", 1.0);
        for (String amount : new String[] {null, "0", "-1", "0.00001", "1000000000000000"}) {
            assertThatThrownBy(() -> request("TX-1", "C-1", amount, "MAD", NOW, features)).as("amount " + amount)
                .isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(request("TX-1", "C-1", "0.0001", "MAD", NOW, features).amount()).isEqualByComparingTo("0.0001");
        assertThat(request("TX-1", "C-1", "999999999999999.9999", "MAD", NOW, features).amount())
            .isEqualByComparingTo("999999999999999.9999");
    }

    @Test
    void refusesBadCurrencyTimestampAndFeatures() {
        var features = Map.of("V1", 1.0);
        for (String currency : new String[] {null, "", "mad", "MA", "MADD", "M D"}) {
            assertThatThrownBy(() -> request("TX-1", "C-1", "42", currency, NOW, features)).as("currency " + currency)
                .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> request("TX-1", "C-1", "42", "MAD", null, features))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> request("TX-1", "C-1", "42", "MAD", NOW, null))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> request("TX-1", "C-1", "42", "MAD", NOW, Map.of()))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> request("TX-1", "C-1", "42", "MAD", NOW, Map.of(" ", 1.0)))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> request("TX-1", "C-1", "42", "MAD", NOW, Map.of("V1", Double.NaN)))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> request("TX-1", "C-1", "42", "MAD", NOW, Map.of("V1", Double.POSITIVE_INFINITY)))
            .isInstanceOf(IllegalArgumentException.class);
        var withNull = new HashMap<String, Double>();
        withNull.put("V1", null);
        assertThatThrownBy(() -> request("TX-1", "C-1", "42", "MAD", NOW, withNull))
            .isInstanceOf(IllegalArgumentException.class);
    }

    // ---- DecisionResponse ----

    @Test
    void acceptsEveryConsistentDecision() {
        assertThat(new DecisionResponse("TX-1", APPROVE, 0.02, 0.1, "m-1", LOW_RISK).transactionStatus()).isEqualTo("EVALUATED");
        assertThat(new DecisionResponse("TX-1", BLOCK, 0.97, 0.1, "m-1", HIGH_PROBABILITY).transactionStatus()).isEqualTo("EVALUATED");
        assertThat(new DecisionResponse("TX-1", REVIEW, 0.5, 0.4, "m-1", HIGH_UNCERTAINTY).transactionStatus()).isEqualTo("PENDING_REVIEW");
        assertThat(new DecisionResponse("TX-1", REVIEW, null, null, null, FALLBACK).transactionStatus()).isEqualTo("PENDING_REVIEW");
        assertThat(new DecisionResponse("TX-1", APPROVE, 0.0, 1.0, "m-1", LOW_RISK).uncertainty()).isEqualTo(1.0);
    }

    @Test
    void refusesADecisionThatContradictsItsReason() {
        assertThatThrownBy(() -> new DecisionResponse("TX-1", APPROVE, 0.9, 0.1, "m-1", HIGH_PROBABILITY))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionResponse("TX-1", BLOCK, 0.1, 0.1, "m-1", LOW_RISK))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionResponse("TX-1", REVIEW, 0.1, 0.1, "m-1", LOW_RISK))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionResponse("TX-1", null, 0.1, 0.1, "m-1", LOW_RISK))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionResponse("TX-1", APPROVE, 0.1, 0.1, "m-1", null))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aFallbackMustNotInventScoresOrAModel() {
        assertThatThrownBy(() -> new DecisionResponse("TX-1", REVIEW, 0.5, null, null, FALLBACK))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionResponse("TX-1", REVIEW, null, 0.5, null, FALLBACK))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionResponse("TX-1", REVIEW, null, null, "m-1", FALLBACK))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aModelDecisionNeedsValidScoresAndAModelVersion() {
        var bad = new Object[][] {
            {null, 0.1, "m-1"}, {0.1, null, "m-1"}, {-0.01, 0.1, "m-1"}, {1.01, 0.1, "m-1"},
            {0.1, -0.01, "m-1"}, {0.1, 1.01, "m-1"}, {Double.NaN, 0.1, "m-1"}, {0.1, Double.POSITIVE_INFINITY, "m-1"},
            {0.1, 0.1, null}, {0.1, 0.1, ""}, {0.1, 0.1, "  "}};
        for (Object[] row : bad) {
            assertThatThrownBy(() -> new DecisionResponse("TX-1", APPROVE, (Double) row[0], (Double) row[1], (String) row[2], LOW_RISK))
                .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void aDecisionNeedsAValidTransactionId() {
        assertThatThrownBy(() -> new DecisionResponse("TX 1", APPROVE, 0.1, 0.1, "m-1", LOW_RISK))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionResponse(null, APPROVE, 0.1, 0.1, "m-1", LOW_RISK))
            .isInstanceOf(IllegalArgumentException.class);
    }

    // ---- RequestFingerprint ----

    final RequestFingerprint fingerprint = new RequestFingerprint(JsonMapper.builder().build());

    @Test
    void theSameContentAlwaysHasTheSameHashWhateverTheFormatting() {
        var ordered = new LinkedHashMap<String, Double>();
        ordered.put("a", 1.0);
        ordered.put("b", 2.5);
        var reversed = new LinkedHashMap<String, Double>();
        reversed.put("b", 2.50);
        reversed.put("a", 1.00);

        var first = fingerprint.hash(request("TX-1", "C-1", "42", "MAD", NOW, ordered));
        var second = fingerprint.hash(request("TX-1", "C-1", "42.0000", "MAD", NOW, reversed));

        assertThat(first).isEqualTo(second).matches("[0-9a-f]{64}");
    }

    @Test
    void anyChangeOfContentChangesTheHash() {
        var base = fingerprint.hash(valid());
        var features = Map.of("V1", -1.0);
        assertThat(fingerprint.hash(request("TX-2", "C-1", "42", "MAD", NOW, features))).isNotEqualTo(base);
        assertThat(fingerprint.hash(request("TX-1", "C-2", "42", "MAD", NOW, features))).isNotEqualTo(base);
        assertThat(fingerprint.hash(request("TX-1", "C-1", "43", "MAD", NOW, features))).isNotEqualTo(base);
        assertThat(fingerprint.hash(request("TX-1", "C-1", "42", "EUR", NOW, features))).isNotEqualTo(base);
        assertThat(fingerprint.hash(request("TX-1", "C-1", "42", "MAD", NOW.plusSeconds(1), features))).isNotEqualTo(base);
        assertThat(fingerprint.hash(request("TX-1", "C-1", "42", "MAD", NOW, Map.of("V1", -1.1)))).isNotEqualTo(base);
        assertThat(fingerprint.hash(request("TX-1", "C-1", "42", "MAD", NOW, Map.of("V2", -1.0)))).isNotEqualTo(base);
    }

    // ---- EvaluationException ----

    @Test
    void anEvaluationExceptionCarriesOnlyItsCode() {
        for (var code : EvaluationException.Code.values()) {
            var exception = new EvaluationException(code);
            assertThat(exception.code()).isEqualTo(code);
            assertThat(exception.getMessage()).isEqualTo(code.name());
        }
    }
}
