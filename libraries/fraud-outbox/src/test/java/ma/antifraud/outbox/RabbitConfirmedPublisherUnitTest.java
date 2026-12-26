package ma.antifraud.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.rabbit.connection.CachingConnectionFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

/** Checks that do not need a broker: argument validation, an unreachable broker, and the producer relay beans. */
class RabbitConfirmedPublisherUnitTest {
    private static PendingEvent event() {
        var id = UUID.randomUUID();
        return new PendingEvent(1, id, "test.created", "{\"event_id\":\"" + id + "\"}");
    }

    @Test
    void refusesAnEmptyExchangeOrANonPositiveTimeout() {
        var factory = new CachingConnectionFactory("127.0.0.1", 1);
        try {
            assertThatThrownBy(() -> new RabbitConfirmedPublisher(factory, " ", Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> new RabbitConfirmedPublisher(factory, null, Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> new RabbitConfirmedPublisher(factory, "fraud.events", Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> new RabbitConfirmedPublisher(factory, "fraud.events", Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class);
        } finally {
            factory.destroy();
        }
    }

    @Test
    void anUnreachableBrokerIsReportedAsAnUnconfirmedPublicationWithoutDetails() {
        var factory = new CachingConnectionFactory("127.0.0.1", 1);
        factory.setConnectionTimeout(500);
        try {
            var publisher = new RabbitConfirmedPublisher(factory, "fraud.events", Duration.ofSeconds(1));
            assertThatThrownBy(() -> publisher.publish(event())).isInstanceOf(OutboxPublishException.class)
                .hasMessage("Publication not confirmed");
        } finally {
            factory.destroy();
        }
    }

    @Test
    void theProducerRelayIsBuiltOnTheUpdatableViewAndThePollerRelaysOneBatch() {
        var factory = new CachingConnectionFactory("127.0.0.1", 1);
        try {
            var configuration = new ProducerRelayConfiguration();
            var relay = configuration.producerRelay(mock(JdbcTemplate.class), mock(PlatformTransactionManager.class),
                factory, new SimpleMeterRegistry(), "fraud.events");
            assertThat(relay).isNotNull();

            var mocked = mock(OutboxRelay.class);
            configuration.producerPoller(mocked).publish();
            verify(mocked).relayBatch();
        } finally {
            factory.destroy();
        }
    }
}
