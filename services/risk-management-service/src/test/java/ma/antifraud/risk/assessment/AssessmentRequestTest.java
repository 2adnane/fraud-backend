package ma.antifraud.risk.assessment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The request is validated once, at construction: no later code has to re-check ids or numbers. */
class AssessmentRequestTest {
    private final Map<String, Double> features = Map.of("amount", 42.0);

    @Test
    void keepsAPrivateImmutableCopyOfTheFeatures() {
        var original = new HashMap<String, Double>();
        original.put("amount", 42.0);
        var request = new AssessmentRequest("T-1", "C-1", original);
        original.put("other", 1.0);

        assertThat(request.features()).containsOnlyKeys("amount");
        assertThatThrownBy(() -> request.features().put("x", 1.0)).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void rejectsInvalidTransactionIds() {
        for (String id : new String[] {null, "", "  ", "has space", "tab\there", "new\nline", "x".repeat(101)}) {
            assertThatThrownBy(() -> new AssessmentRequest(id, "C-1", features)).as("transaction id [%s]", id)
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("transactionId");
        }
        assertThat(new AssessmentRequest("x".repeat(100), "C-1", features).transactionId()).hasSize(100);
    }

    @Test
    void rejectsInvalidCustomerIds() {
        for (String id : new String[] {null, "", " ", "C 1", "C\u0000", "c".repeat(31)}) {
            assertThatThrownBy(() -> new AssessmentRequest("T-1", id, features)).as("customer id [%s]", id)
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("customerId");
        }
        assertThat(new AssessmentRequest("T-1", "c".repeat(30), features).customerId()).hasSize(30);
    }

    @Test
    void rejectsMissingOrEmptyFeatures() {
        assertThatThrownBy(() -> new AssessmentRequest("T-1", "C-1", null))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Features are required");
        assertThatThrownBy(() -> new AssessmentRequest("T-1", "C-1", Map.of()))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Features are required");
    }

    @Test
    void rejectsFeaturesWithoutANameOrWithANonFiniteValue() {
        var nullName = new HashMap<String, Double>();
        nullName.put(null, 1.0);
        var blankName = new HashMap<String, Double>();
        blankName.put(" ", 1.0);
        var nullValue = new HashMap<String, Double>();
        nullValue.put("amount", null);
        for (var bad : java.util.List.of(nullName, blankName, nullValue, Map.of("amount", Double.NaN),
                Map.of("amount", Double.POSITIVE_INFINITY), Map.of("amount", Double.NEGATIVE_INFINITY))) {
            assertThatThrownBy(() -> new AssessmentRequest("T-1", "C-1", bad)).as("features %s", bad)
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("finite numeric");
        }
    }
}
