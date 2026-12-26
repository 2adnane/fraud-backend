package ma.antifraud.consumers;

import static ma.antifraud.consumers.EventEnvelopeTest.JSON;
import static ma.antifraud.consumers.EventEnvelopeTest.message;
import static ma.antifraud.consumers.EventEnvelopeTest.valid;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.amqp.ImmediateRequeueAmqpException;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.transaction.CannotCreateTransactionException;

/** How a consumer reacts to good, bad and temporarily undeliverable events. */
class EventDeliveryTest {
    static org.springframework.amqp.core.Message good() { return message(valid(), EventEnvelopeTest.TYPE); }

    @Test
    void handsAValidEventToTheHandlerOnceWithItsTraceIdInTheLogContext() {
        var delivery = new EventDelivery(JSON);
        var calls = new AtomicInteger();
        var seenTrace = new AtomicReference<String>();
        var seenId = new AtomicReference<java.util.UUID>();

        delivery.receive(good(), event -> {
            calls.incrementAndGet();
            seenTrace.set(MDC.get("traceId"));
            seenId.set(event.id());
        });

        assertThat(calls).hasValue(1);
        assertThat(seenTrace.get()).isEqualTo("trace-1");
        assertThat(seenId.get()).isEqualTo(java.util.UUID.fromString(EventEnvelopeTest.ID));
        assertThat(MDC.get("traceId")).as("the trace id must not leak to the next message").isNull();
    }

    @Test
    void rejectsAnInvalidEventWithoutCallingTheHandler() {
        var delivery = new EventDelivery(JSON);
        var calls = new AtomicInteger();
        var broken = message("{not json", EventEnvelopeTest.TYPE);

        assertThatThrownBy(() -> delivery.receive(broken, event -> calls.incrementAndGet()))
            .isInstanceOf(AmqpRejectAndDontRequeueException.class);
        assertThat(calls).hasValue(0);
    }

    @Test
    void aBusinessErrorIsNotRetried() {
        var delivery = new EventDelivery(JSON);
        var calls = new AtomicInteger();

        assertThatThrownBy(() -> delivery.receive(good(), event -> {
            calls.incrementAndGet();
            throw new IllegalStateException("business rule");
        })).isInstanceOf(IllegalStateException.class);
        assertThat(calls).hasValue(1);
        assertThat(MDC.get("traceId")).isNull();
    }

    @Test
    void retriesAfterADatabaseOutage() {
        var delivery = new EventDelivery(JSON);
        var calls = new AtomicInteger();

        delivery.receive(good(), event -> {
            if (calls.incrementAndGet() == 1) throw new DataRetrievalFailureException("database down");
        });

        assertThat(calls).hasValue(2);
    }

    @Test
    void retriesAfterATransactionFailure() {
        var delivery = new EventDelivery(JSON);
        var calls = new AtomicInteger();

        delivery.receive(good(), event -> {
            if (calls.incrementAndGet() == 1) throw new CannotCreateTransactionException("no connection");
        });

        assertThat(calls).hasValue(2);
    }

    @Test
    void putsTheMessageBackOnTheQueueWhenTheApplicationIsStopping() {
        var delivery = new EventDelivery(JSON);
        var calls = new AtomicInteger();
        delivery.stop();

        assertThatThrownBy(() -> delivery.receive(good(), event -> calls.incrementAndGet()))
            .isInstanceOf(ImmediateRequeueAmqpException.class);
        assertThat(calls).as("an event must not be half-processed during shutdown").hasValue(0);
    }

    @Test
    void putsTheMessageBackWhenTheThreadIsInterruptedWhileWaitingToRetry() {
        var delivery = new EventDelivery(JSON);
        Thread.currentThread().interrupt();
        try {
            assertThatThrownBy(() -> delivery.receive(good(), event -> {
                throw new DataRetrievalFailureException("database down");
            })).isInstanceOf(ImmediateRequeueAmqpException.class);
            assertThat(Thread.currentThread().isInterrupted()).as("interruption is preserved").isTrue();
        } finally {
            Thread.interrupted();
        }
    }
}
