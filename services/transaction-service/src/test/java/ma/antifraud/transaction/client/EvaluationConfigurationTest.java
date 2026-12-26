package ma.antifraud.transaction.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import java.time.Duration;
import ma.antifraud.transaction.evaluation.TransactionStore;
import org.junit.jupiter.api.Test;

/** The evaluation lease must outlive every network budget, otherwise two workers could evaluate the same transaction. */
class EvaluationConfigurationTest {
    final EvaluationConfiguration configuration = new EvaluationConfiguration();
    final TransactionStore store = mock(TransactionStore.class);
    final BackendClients clients = mock(BackendClients.class);

    @Test
    void buildsTheServiceWhenTheLeaseCoversTheAuthenticationAndRiskBudgets() {
        // 2 x auth (3s) + risk (3s) + 1s margin = 10s, so 11s is enough.
        var service = configuration.transactionEvaluationService(store, clients, Duration.ofSeconds(11),
            Duration.ofSeconds(3), Duration.ofSeconds(3));
        assertThat(service).isNotNull();
    }

    @Test
    void refusesALeaseThatCouldExpireWhileAnEvaluationIsStillRunning() {
        assertThatThrownBy(() -> configuration.transactionEvaluationService(store, clients, Duration.ofSeconds(10),
            Duration.ofSeconds(3), Duration.ofSeconds(3))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> configuration.transactionEvaluationService(store, clients, Duration.ofSeconds(5),
            Duration.ofSeconds(3), Duration.ofSeconds(3))).isInstanceOf(IllegalArgumentException.class);
    }
}
