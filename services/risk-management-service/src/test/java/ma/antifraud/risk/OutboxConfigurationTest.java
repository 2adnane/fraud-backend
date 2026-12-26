package ma.antifraud.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Duration;
import ma.antifraud.outbox.ConfirmedPublisher;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import tools.jackson.databind.json.JsonMapper;

/** The relay beans are only built when outbox.enabled=true, so they are checked here directly. */
class OutboxConfigurationTest {
    private final OutboxConfiguration.RelayConfiguration relay = new OutboxConfiguration.RelayConfiguration();

    @Test
    void buildsTheWriterAndTheConnectionFactory() {
        assertThat(new OutboxConfiguration().outboxWriter(mock(JdbcTemplate.class), JsonMapper.builder().build())).isNotNull();

        var connection = relay.outboxConnectionFactory("rabbit.internal", 5673, "svc-risk", "not-a-real-password",
            "fraud", Duration.ofSeconds(2));
        try {
            assertThat(connection.getHost()).isEqualTo("rabbit.internal");
            assertThat(connection.getPort()).isEqualTo(5673);
            assertThat(connection.getVirtualHost()).isEqualTo("fraud");
        } finally {
            connection.destroy();
        }
    }

    @Test
    void refusesMissingCredentialsOrANonPositiveTimeout() {
        assertThatThrownBy(() -> relay.outboxConnectionFactory("h", 5672, " ", "p", "fraud", Duration.ofSeconds(2)))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> relay.outboxConnectionFactory("h", 5672, "u", "", "fraud", Duration.ofSeconds(2)))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> relay.outboxConnectionFactory("h", 5672, "u", "p", "fraud", Duration.ZERO))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void buildsThePublisherTheRelayAndTheJobsWithoutConnectingToTheBroker() {
        var connection = relay.outboxConnectionFactory("rabbit.internal", 5672, "u", "p", "fraud", Duration.ofSeconds(2));
        try {
            var publisher = relay.outboxPublisher(connection, "fraud.events", Duration.ofSeconds(2));
            assertThat(publisher).isNotNull();

            var metrics = new SimpleMeterRegistry();
            var built = relay.outboxRelay(mock(JdbcTemplate.class), mock(PlatformTransactionManager.class),
                mock(ConfirmedPublisher.class), metrics, 20, 60, "review.completed, transaction.review");
            assertThat(built).isNotNull();
            assertThat(relay.outboxJobs(built, 0)).isNotNull();
        } finally {
            connection.destroy();
        }
    }

    @Test
    void anEmptyRoutingKeyListMeansEveryEventAndWildcardsAreRefused() {
        var jdbc = mock(JdbcTemplate.class);
        var transactions = mock(PlatformTransactionManager.class);
        var publisher = mock(ConfirmedPublisher.class);

        assertThat(relay.outboxRelay(jdbc, transactions, publisher, new SimpleMeterRegistry(), 20, 60, "  ")).isNotNull();
        assertThatThrownBy(() -> relay.outboxRelay(jdbc, transactions, publisher, new SimpleMeterRegistry(), 20, 60, "review.*"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> relay.outboxRelay(jdbc, transactions, publisher, new SimpleMeterRegistry(), 0, 60, ""))
            .isInstanceOf(IllegalArgumentException.class);
    }
}
