package ma.antifraud.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.rabbit.connection.CachingConnectionFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

/**
 * The publisher against a real RabbitMQ (Testcontainers): a message is persistent JSON with the event id, and an
 * unroutable event (acknowledged but returned by the broker) is a failure, never a silent loss.
 * Skipped automatically when Docker is not available.
 */
@Testcontainers(disabledWithoutDocker = true)
class RabbitConfirmedPublisherContainerTest {
    @Container
    @SuppressWarnings({"rawtypes", "unchecked"})
    static final GenericContainer rabbit = new GenericContainer(DockerImageName.parse("rabbitmq:4-alpine"))
        .withExposedPorts(5672)
        .withEnv("RABBITMQ_DEFAULT_USER", "test")
        .withEnv("RABBITMQ_DEFAULT_PASS", "test-only-password")
        .waitingFor(Wait.forLogMessage(".*Server startup complete.*", 1).withStartupTimeout(Duration.ofMinutes(2)));

    private CachingConnectionFactory factory() {
        var factory = new CachingConnectionFactory(rabbit.getHost(), rabbit.getMappedPort(5672));
        factory.setUsername("test");
        factory.setPassword("test-only-password");
        factory.setConnectionTimeout(5000);
        return factory;
    }

    @Test
    void confirmsPersistentJsonAndRejectsUnroutableEvents() throws Exception {
        var factory = factory();
        String exchange = "outbox.check." + UUID.randomUUID();
        String queue = exchange + ".q";
        var publisher = new RabbitConfirmedPublisher(factory, exchange, Duration.ofSeconds(5));
        var channel = factory.createConnection().createChannel(false);
        try {
            channel.exchangeDeclare(exchange, "topic", true);
            channel.queueDeclare(queue, true, false, false, null);
            channel.queueBind(queue, exchange, "test.created");

            var id = UUID.randomUUID();
            String json = "{\"event_id\":\"" + id + "\",\"type\":\"TestCreated\"}";
            publisher.publish(new PendingEvent(1, id, "test.created", json));

            var received = channel.basicGet(queue, true);
            assertThat(received).isNotNull();
            assertThat(new String(received.getBody(), StandardCharsets.UTF_8)).isEqualTo(json);
            assertThat(received.getProps().getMessageId()).isEqualTo(id.toString());
            assertThat(received.getProps().getDeliveryMode()).isEqualTo(2);
            assertThat(received.getProps().getContentType()).isEqualTo("application/json");
            var headers = received.getProps().getHeaders();
            assertThat(headers == null || !headers.containsKey("__TypeId__")).isTrue();

            // No queue is bound to this key: the broker acknowledges, then returns the message. That is a failure.
            assertThatThrownBy(() -> publisher.publish(new PendingEvent(2, UUID.randomUUID(), "no.binding", json)))
                .isInstanceOf(OutboxPublishException.class);

            channel.queueBind(queue, exchange, "no.binding");
            publisher.publish(new PendingEvent(2, id, "no.binding", json));
            assertThat(channel.basicGet(queue, true).getProps().getMessageId()).isEqualTo(id.toString());
        } finally {
            try {
                channel.queueDelete(queue);
                channel.exchangeDelete(exchange);
                channel.close();
            } finally {
                factory.destroy();
            }
        }
    }

    @Test
    void anExchangeThatDoesNotExistIsAFailureNotALoss() {
        var factory = factory();
        try {
            var publisher = new RabbitConfirmedPublisher(factory, "exchange.that.does.not.exist." + UUID.randomUUID(),
                Duration.ofSeconds(3));
            assertThatThrownBy(() -> publisher.publish(new PendingEvent(1, UUID.randomUUID(), "a.b", "{}")))
                .isInstanceOf(OutboxPublishException.class);
        } finally {
            factory.destroy();
        }
    }
}
