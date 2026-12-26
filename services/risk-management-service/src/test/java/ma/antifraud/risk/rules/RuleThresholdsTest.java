package ma.antifraud.risk.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class RuleThresholdsTest {
    @Test
    void acceptsValuesFromZeroToOneIncluded() {
        assertThat(new RuleThresholds(0.0, 1.0).probabilityThreshold()).isZero();
        assertThat(new RuleThresholds(1.0, 0.0).uncertaintyThreshold()).isZero();
        var middle = new RuleThresholds(0.8, 0.25);
        assertThat(middle.probabilityThreshold()).isEqualTo(0.8);
        assertThat(middle.uncertaintyThreshold()).isEqualTo(0.25);
    }

    @Test
    void bothThresholdsAreRequired() {
        assertThatThrownBy(() -> new RuleThresholds(null, 0.25)).isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Both thresholds");
        assertThatThrownBy(() -> new RuleThresholds(0.8, null)).isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Both thresholds");
    }

    @Test
    void rejectsOutOfRangeAndNonFiniteValues() {
        for (double bad : new double[] {-0.01, 1.01, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
            assertThatThrownBy(() -> new RuleThresholds(bad, 0.25)).as("probability %s", bad)
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> new RuleThresholds(0.8, bad)).as("uncertainty %s", bad)
                .isInstanceOf(IllegalArgumentException.class);
        }
    }
}
