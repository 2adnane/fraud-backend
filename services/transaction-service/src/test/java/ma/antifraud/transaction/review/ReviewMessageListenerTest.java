package ma.antifraud.transaction.review;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.amqp.ImmediateRequeueAmqpException;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.transaction.CannotCreateTransactionException;
import tools.jackson.databind.json.JsonMapper;

/** How the review consumer reacts to good, bad and undeliverable review.completed messages. */
class ReviewMessageListenerTest {
    static final JsonMapper JSON = JsonMapper.builder().build();

    ReviewCompletionService service;
    ReviewMessageListener listener;

    static Message message(String body) {
        return new Message(body.getBytes(StandardCharsets.UTF_8), new MessageProperties());
    }

    @BeforeEach
    void setUp() {
        service = mock(ReviewCompletionService.class);
        listener = new ReviewMessageListener(service, JSON, Duration.ofMillis(1), Duration.ofMillis(5));
    }

    @AfterEach
    void cleanUp() {
        MDC.clear();
        Thread.interrupted();
    }

    @Test
    void passesAValidEventToTheServiceOnceWithItsTraceIdInTheLogContext() {
        var seenTrace = new AtomicReference<String>();
        org.mockito.Mockito.doAnswer(call -> { seenTrace.set(MDC.get("traceId")); return null; })
            .when(service).accept(any());

        listener.onMessage(message(ReviewCompletedTest.valid()));

        var captor = ArgumentCaptor.forClass(ReviewCompleted.class);
        verify(service).accept(captor.capture());
        assertThat(captor.getValue().transactionId()).isEqualTo("TX-1");
        assertThat(seenTrace.get()).isEqualTo("trace-1");
        assertThat(MDC.get("traceId")).as("no trace id leaks to the next message").isNull();
    }

    @Test
    void restoresTheLogContextThatExistedBeforeTheMessage() {
        MDC.put("traceId", "outer");
        MDC.put("other", "kept");

        listener.onMessage(message(ReviewCompletedTest.valid()));

        assertThat(MDC.get("traceId")).isEqualTo("outer");
        assertThat(MDC.get("other")).isEqualTo("kept");
    }

    @Test
    void rejectsAnUndecodableMessageWithoutRequeueAndWithoutCallingTheService() {
        assertThatThrownBy(() -> listener.onMessage(message("{not json")))
            .isInstanceOf(AmqpRejectAndDontRequeueException.class);
        assertThatThrownBy(() -> listener.onMessage(message("")))
            .isInstanceOf(AmqpRejectAndDontRequeueException.class);
        verify(service, never()).accept(any());
    }

    @Test
    void rejectsAnEventTheBusinessRulesRefuseAndHidesTheReason() {
        doThrow(new InvalidReviewEventException("Conflicting event ID SECRET")).when(service).accept(any());

        assertThatThrownBy(() -> listener.onMessage(message(ReviewCompletedTest.valid())))
            .isInstanceOf(AmqpRejectAndDontRequeueException.class)
            .hasMessageNotContaining("SECRET");
        verify(service, times(1)).accept(any());
    }

    @Test
    void retriesWhileTheDatabaseIsUnavailableThenSucceeds() {
        doThrow(new DataRetrievalFailureException("down")).doThrow(new CannotCreateTransactionException("down"))
            .doNothing().when(service).accept(any());

        listener.onMessage(message(ReviewCompletedTest.valid()));

        verify(service, times(3)).accept(any());
    }

    @Test
    void aProgrammingErrorIsNotRetriedOrHidden() {
        doThrow(new IllegalStateException("bug")).when(service).accept(any());

        assertThatThrownBy(() -> listener.onMessage(message(ReviewCompletedTest.valid())))
            .isInstanceOf(IllegalStateException.class).hasMessage("bug");
        verify(service, times(1)).accept(any());
    }

    @Test
    void putsTheMessageBackWhenTheConsumerIsStopping() {
        listener.stop();

        assertThatThrownBy(() -> listener.onMessage(message(ReviewCompletedTest.valid())))
            .isInstanceOf(ImmediateRequeueAmqpException.class);
        verify(service, never()).accept(any());
    }

    @Test
    void putsTheMessageBackWhenInterruptedWhileWaitingToRetry() {
        doThrow(new DataRetrievalFailureException("down")).when(service).accept(any());
        Thread.currentThread().interrupt();

        assertThatThrownBy(() -> listener.onMessage(message(ReviewCompletedTest.valid())))
            .isInstanceOf(ImmediateRequeueAmqpException.class);
        assertThat(Thread.currentThread().isInterrupted()).isTrue();
    }

    @Test
    void refusesUnreasonableRetryDelays() {
        assertThatThrownBy(() -> new ReviewMessageListener(service, JSON, Duration.ZERO, Duration.ofSeconds(1)))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ReviewMessageListener(service, JSON, Duration.ofSeconds(2), Duration.ofSeconds(1)))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ReviewMessageListener(service, JSON, Duration.ofSeconds(1), Duration.ofSeconds(31)))
            .isInstanceOf(IllegalArgumentException.class);
        new ReviewMessageListener(service, JSON, Duration.ofSeconds(30), Duration.ofSeconds(30));
    }
}
