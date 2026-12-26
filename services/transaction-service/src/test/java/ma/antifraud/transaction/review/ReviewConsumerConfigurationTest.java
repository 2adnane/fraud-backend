package ma.antifraud.transaction.review;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.core.AcknowledgeMode;
import tools.jackson.databind.json.JsonMapper;

/** Wiring of the RabbitMQ consumer: nothing is connected here, only the configuration rules are checked. */
class ReviewConsumerConfigurationTest {
    final ReviewConsumerConfiguration configuration = new ReviewConsumerConfiguration();

    @Test
    void buildsTheConnectionFactoryFromItsSettings() {
        var factory = configuration.reviewConnectionFactory("rabbit.internal", 5672, "svc-transaction", "not-a-real-password", "/fraud");
        try {
            assertThat(factory.getHost()).isEqualTo("rabbit.internal");
            assertThat(factory.getPort()).isEqualTo(5672);
            assertThat(factory.getUsername()).isEqualTo("svc-transaction");
            assertThat(factory.getVirtualHost()).isEqualTo("/fraud");
        } finally {
            factory.destroy();
        }
    }

    @Test
    void refusesToConnectWithoutBrokerCredentials() {
        assertThatThrownBy(() -> configuration.reviewConnectionFactory("h", 5672, "", "pw", "/"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> configuration.reviewConnectionFactory("h", 5672, "user", " ", "/"))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void buildsTheListenerAndAContainerWithSafeAcknowledgementSettings() {
        var service = mock(ReviewCompletionService.class);
        var listener = configuration.reviewMessageListener(service, JsonMapper.builder().build(),
            Duration.ofSeconds(1), Duration.ofSeconds(30));
        var factory = configuration.reviewConnectionFactory("rabbit.internal", 5672, "svc-transaction", "not-a-real-password", "/");
        try {
            var container = configuration.reviewContainer(factory, listener, "transaction-review.q");

            assertThat(container.getQueueNames()).containsExactly("transaction-review.q");
            assertThat(container.isRunning()).as("nothing connects until the application starts it").isFalse();
            assertThat(container.getAcknowledgeMode()).isEqualTo(AcknowledgeMode.AUTO);
        } finally {
            factory.destroy();
        }
    }

    @Test
    void refusesAContainerWithoutAQueueName() {
        var listener = mock(ReviewMessageListener.class);
        var factory = configuration.reviewConnectionFactory("rabbit.internal", 5672, "svc-transaction", "not-a-real-password", "/");
        try {
            assertThatThrownBy(() -> configuration.reviewContainer(factory, listener, " "))
                .isInstanceOf(IllegalArgumentException.class);
        } finally {
            factory.destroy();
        }
    }

    @Test
    void stopsTheListenerWhenTheApplicationIsClosing() {
        var listener = mock(ReviewMessageListener.class);

        configuration.shutdownReviewListener(listener).onClose();

        verify(listener).stop();
    }
}
