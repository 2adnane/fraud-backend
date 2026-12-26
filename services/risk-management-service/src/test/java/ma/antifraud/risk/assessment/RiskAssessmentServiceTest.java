package ma.antifraud.risk.assessment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import ma.antifraud.risk.domain.DecisionEngine.Decision;
import ma.antifraud.risk.domain.DecisionEngine.Outcome;
import ma.antifraud.risk.domain.DecisionEngine.Prediction;
import ma.antifraud.risk.domain.DecisionEngine.Reason;
import ma.antifraud.risk.domain.DecisionEngine.Rules;
import ma.antifraud.risk.ml.MlClient;
import ma.antifraud.risk.ml.MlContractException;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** The service only orchestrates: replay, rules, inference, decision, save. Store and model are mocked. */
class RiskAssessmentServiceTest {
    private final RiskDecisionStore store = mock(RiskDecisionStore.class);
    private final MlClient ml = mock(MlClient.class);
    private final RiskAssessmentService service = new RiskAssessmentService(store, ml);
    private final AssessmentRequest request = new AssessmentRequest("T-1", "C-1", Map.of("amount", 42.0));
    private final Rules rules = new Rules(3, 0.8, 0.25);
    private final StoredAssessment stored = new StoredAssessment("T-1", "C-1", Decision.APPROVE, Reason.LOW_RISK,
        0.05, 0.1, "m-1", 5L, 3, 0.8, 0.25, null, Instant.parse("2026-12-01T10:00:00Z"));

    private Outcome outcomeSavedFor(Optional<Prediction> prediction) {
        when(store.find("T-1")).thenReturn(Optional.empty());
        when(store.activeRules()).thenReturn(rules);
        when(ml.predict(any(), anyString())).thenReturn(prediction);
        when(store.save(any(), any(), any(), any(), anyString())).thenReturn(stored);
        service.assess(request, "trace-1");
        var outcome = ArgumentCaptor.forClass(Outcome.class);
        verify(store).save(eq(request), eq(rules), eq(prediction), outcome.capture(), eq("trace-1"));
        return outcome.getValue();
    }

    @Test
    void anAlreadyDecidedTransactionIsReturnedWithoutCallingTheModelAgain() {
        when(store.find("T-1")).thenReturn(Optional.of(stored));

        assertThat(service.assess(request, "trace-1")).isSameAs(stored);

        verifyNoInteractions(ml);
        verify(store, never()).save(any(), any(), any(), any(), any());
    }

    @Test
    void approvesALowRiskPredictionAndSavesItWithTheRulesThatWereActive() {
        assertThat(outcomeSavedFor(Optional.of(new Prediction(0.05, 0.1, "m-1", 5))))
            .isEqualTo(new Outcome(Decision.APPROVE, Reason.LOW_RISK));
    }

    @Test
    void blocksAHighProbabilityPrediction() {
        assertThat(outcomeSavedFor(Optional.of(new Prediction(0.95, 0.1, "m-1", 5))))
            .isEqualTo(new Outcome(Decision.BLOCK, Reason.HIGH_PROBABILITY));
    }

    @Test
    void sendsAnUncertainPredictionToReview() {
        assertThat(outcomeSavedFor(Optional.of(new Prediction(0.95, 0.6, "m-1", 5))))
            .isEqualTo(new Outcome(Decision.REVIEW, Reason.HIGH_UNCERTAINTY));
    }

    @Test
    void sendsToReviewWhenTheModelIsUnavailable() {
        assertThat(outcomeSavedFor(Optional.empty())).isEqualTo(new Outcome(Decision.REVIEW, Reason.FALLBACK));
    }

    @Test
    void passesAValidTraceIdToTheModel() {
        when(store.find("T-1")).thenReturn(Optional.empty());
        when(store.activeRules()).thenReturn(rules);
        when(ml.predict(any(), anyString())).thenReturn(Optional.empty());
        when(store.save(any(), any(), any(), any(), anyString())).thenReturn(stored);

        service.assess(request, "Trace_ID-42");

        verify(ml).predict(request, "Trace_ID-42");
    }

    @Test
    void replacesAMissingOrUnsafeTraceIdWithAFreshOne() {
        when(store.find("T-1")).thenReturn(Optional.empty());
        when(store.activeRules()).thenReturn(rules);
        when(ml.predict(any(), anyString())).thenReturn(Optional.empty());
        when(store.save(any(), any(), any(), any(), anyString())).thenReturn(stored);

        for (String incoming : new String[] {null, "", "bad id!", "x".repeat(65), "a\nb", "<script>"}) {
            service.assess(request, incoming);
        }

        var traces = ArgumentCaptor.forClass(String.class);
        verify(ml, org.mockito.Mockito.times(6)).predict(eq(request), traces.capture());
        for (String trace : traces.getAllValues()) {
            assertThat(UUID.fromString(trace)).isNotNull();
        }
    }

    @Test
    void doesNotCallTheModelWhenNoRulesAreConfigured() {
        when(store.find("T-1")).thenReturn(Optional.empty());
        when(store.activeRules()).thenThrow(new RulesUnavailableException());

        assertThatThrownBy(() -> service.assess(request, "trace-1")).isInstanceOf(RulesUnavailableException.class);

        verifyNoInteractions(ml);
        verify(store, never()).save(any(), any(), any(), any(), any());
    }

    @Test
    void anInvalidModelAnswerIsNeverSavedAsADecision() {
        when(store.find("T-1")).thenReturn(Optional.empty());
        when(store.activeRules()).thenReturn(rules);
        when(ml.predict(any(), anyString())).thenThrow(new MlContractException("Invalid ML response schema"));

        assertThatThrownBy(() -> service.assess(request, "trace-1")).isInstanceOf(MlContractException.class);

        verify(store, never()).save(any(), any(), any(), any(), any());
    }
}
