package ma.antifraud.transaction.evaluation;

import static ma.antifraud.transaction.evaluation.DecisionResponse.Decision.APPROVE;
import static ma.antifraud.transaction.evaluation.DecisionResponse.Reason.LOW_RISK;
import static ma.antifraud.transaction.evaluation.EvaluationException.Code.CUSTOMER_NOT_FOUND;
import static ma.antifraud.transaction.evaluation.EvaluationException.Code.CUSTOMER_UNAVAILABLE;
import static ma.antifraud.transaction.evaluation.EvaluationException.Code.INVALID_RISK_RESPONSE;
import static ma.antifraud.transaction.evaluation.EvaluationException.Code.IN_PROGRESS;
import static ma.antifraud.transaction.evaluation.EvaluationException.Code.RISK_UNAVAILABLE;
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

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/** The orchestration of one evaluation, with the store, the customer service and the risk service replaced by mocks. */
class TransactionEvaluationServiceTest {
    static final String KEY = "key-1";
    static final EvaluationRequest REQUEST = EvaluationModelTest.valid();
    static final DecisionResponse APPROVED = new DecisionResponse("TX-1", APPROVE, 0.02, 0.1, "m-1", LOW_RISK);

    TransactionStore store;
    CustomerLookup customers;
    RiskAssessor risk;
    TransactionEvaluationService service;
    final UUID token = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        store = mock(TransactionStore.class);
        customers = mock(CustomerLookup.class);
        risk = mock(RiskAssessor.class);
        service = new TransactionEvaluationService(store, customers, risk, Duration.ofSeconds(30));
        when(store.fingerprint(any())).thenReturn("hash-1");
        when(store.lookup(eq(KEY), eq("TX-1"), eq("hash-1"))).thenReturn(Optional.empty());
        when(customers.lookup(anyString(), anyString())).thenReturn(CustomerLookup.Result.FOUND);
        when(store.acquire(eq(KEY), eq(REQUEST), eq("hash-1"), any())).thenReturn(new TransactionStore.Claim(token, null));
        when(risk.assess(any(), anyString())).thenReturn(APPROVED);
        when(store.complete(eq(KEY), eq("TX-1"), eq(token), any())).thenReturn(APPROVED);
    }

    @AfterEach
    void cleanUp() { TransactionSynchronizationManager.setActualTransactionActive(false); }

    @Test
    void evaluatesAndStoresANewTransaction() {
        var response = service.evaluate(KEY, REQUEST, "trace-1");

        assertThat(response).isEqualTo(APPROVED);
        verify(customers).lookup("C-1", "trace-1");
        verify(risk).assess(REQUEST, "trace-1");
        verify(store).complete(KEY, "TX-1", token, APPROVED);
        verify(store, never()).release(any(), any());
    }

    @Test
    void generatesATraceIdWhenTheIncomingOneIsMissingOrUnsafe() {
        for (String incoming : new String[] {null, "", "bad trace", "line\nbreak", "a".repeat(65)}) {
            service.evaluate(KEY, REQUEST, incoming);
        }
        var captor = ArgumentCaptor.forClass(String.class);
        verify(customers, org.mockito.Mockito.times(5)).lookup(eq("C-1"), captor.capture());
        for (String used : captor.getAllValues()) assertThat(UUID.fromString(used)).isNotNull();
    }

    @Test
    void aReplayReturnsTheStoredAnswerWithoutCallingAnyService() {
        var stored = new TransactionStore.Submission(KEY, "TX-1", "hash-1", APPROVED, null);
        when(store.lookup(KEY, "TX-1", "hash-1")).thenReturn(Optional.of(stored));

        assertThat(service.evaluate(KEY, REQUEST, "t")).isEqualTo(APPROVED);

        verifyNoInteractions(customers, risk);
        verify(store, never()).acquire(any(), any(), any(), any());
    }

    @Test
    void anUnfinishedEarlierAttemptIsResumedWithoutCheckingTheCustomerAgain() {
        var pending = new TransactionStore.Submission(KEY, "TX-1", "hash-1", null, UUID.randomUUID());
        when(store.lookup(KEY, "TX-1", "hash-1")).thenReturn(Optional.of(pending));

        assertThat(service.evaluate(KEY, REQUEST, "t")).isEqualTo(APPROVED);

        verifyNoInteractions(customers);
        verify(risk).assess(REQUEST, "t");
    }

    @Test
    void anAnswerStoredByAConcurrentWorkerIsReturnedWithoutAskingRiskAgain() {
        when(store.acquire(eq(KEY), eq(REQUEST), eq("hash-1"), any())).thenReturn(new TransactionStore.Claim(null, APPROVED));

        assertThat(service.evaluate(KEY, REQUEST, "t")).isEqualTo(APPROVED);

        verifyNoInteractions(risk);
        verify(store, never()).complete(any(), any(), any(), any());
    }

    @Test
    void anUnknownCustomerNeverReachesTheStoreOrRisk() {
        when(customers.lookup(anyString(), anyString())).thenReturn(CustomerLookup.Result.NOT_FOUND);

        assertThatThrownBy(() -> service.evaluate(KEY, REQUEST, "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(CUSTOMER_NOT_FOUND));

        verify(store, never()).acquire(any(), any(), any(), any());
        verifyNoInteractions(risk);
    }

    @Test
    void aCustomerServiceOutageNeverReachesTheStoreOrRisk() {
        when(customers.lookup(anyString(), anyString())).thenReturn(CustomerLookup.Result.UNAVAILABLE);

        assertThatThrownBy(() -> service.evaluate(KEY, REQUEST, "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(CUSTOMER_UNAVAILABLE));

        verify(store, never()).acquire(any(), any(), any(), any());
        verifyNoInteractions(risk);
    }

    @Test
    void aMissingOrMismatchedRiskAnswerIsRejectedAndTheClaimReleased() {
        when(risk.assess(any(), anyString())).thenReturn(null);
        assertThatThrownBy(() -> service.evaluate(KEY, REQUEST, "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(INVALID_RISK_RESPONSE));

        when(risk.assess(any(), anyString())).thenReturn(new DecisionResponse("OTHER", APPROVE, 0.02, 0.1, "m-1", LOW_RISK));
        assertThatThrownBy(() -> service.evaluate(KEY, REQUEST, "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(INVALID_RISK_RESPONSE));

        verify(store, org.mockito.Mockito.times(2)).release(KEY, token);
        verify(store, never()).complete(any(), any(), any(), any());
    }

    @Test
    void aRiskFailureIsRethrownAndTheClaimReleasedSoTheClientCanRetry() {
        when(risk.assess(any(), anyString())).thenThrow(new EvaluationException(RISK_UNAVAILABLE));

        assertThatThrownBy(() -> service.evaluate(KEY, REQUEST, "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(RISK_UNAVAILABLE));

        verify(store).release(KEY, token);
    }

    @Test
    void ifReleasingTheClaimFailsTheOriginalErrorIsKept() {
        when(risk.assess(any(), anyString())).thenThrow(new EvaluationException(RISK_UNAVAILABLE));
        var releaseFailure = new IllegalStateException("database down");
        org.mockito.Mockito.doThrow(releaseFailure).when(store).release(KEY, token);

        assertThatThrownBy(() -> service.evaluate(KEY, REQUEST, "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> {
                assertThat(e.code()).isEqualTo(RISK_UNAVAILABLE);
                assertThat(e.getSuppressed()).containsExactly(releaseFailure);
            });
    }

    @Test
    void aLostClaimDuringCompletionIsReportedAsInProgress() {
        when(store.complete(any(), any(), any(), any())).thenThrow(new EvaluationException(IN_PROGRESS));

        assertThatThrownBy(() -> service.evaluate(KEY, REQUEST, "t"))
            .isInstanceOfSatisfying(EvaluationException.class, e -> assertThat(e.code()).isEqualTo(IN_PROGRESS));

        verify(store).release(KEY, token);
    }

    @Test
    void refusesToRunInsideADatabaseTransaction() {
        TransactionSynchronizationManager.setActualTransactionActive(true);

        assertThatThrownBy(() -> service.evaluate(KEY, REQUEST, "t")).isInstanceOf(IllegalStateException.class);

        verifyNoInteractions(store, customers, risk);
    }

    @Test
    void refusesABadIdempotencyKeyOrARequestThatIsMissing() {
        for (String key : new String[] {null, "", "  ", "has space", "tab\there", "x".repeat(201)}) {
            assertThatThrownBy(() -> service.evaluate(key, REQUEST, "t")).as("key " + key)
                .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> service.evaluate(KEY, null, "t")).isInstanceOf(NullPointerException.class);
        verifyNoInteractions(customers, risk);
    }

    @Test
    void refusesToBeBuiltWithoutItsCollaboratorsOrWithAnUnusableLease() {
        assertThatThrownBy(() -> new TransactionEvaluationService(null, customers, risk, Duration.ofSeconds(1)))
            .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new TransactionEvaluationService(store, null, risk, Duration.ofSeconds(1)))
            .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new TransactionEvaluationService(store, customers, null, Duration.ofSeconds(1)))
            .isInstanceOf(NullPointerException.class);
        for (Duration lease : new Duration[] {null, Duration.ZERO, Duration.ofSeconds(-1), Duration.ofNanos(1)}) {
            assertThatThrownBy(() -> new TransactionEvaluationService(store, customers, risk, lease)).as("lease " + lease)
                .isInstanceOf(IllegalArgumentException.class);
        }
    }
}
