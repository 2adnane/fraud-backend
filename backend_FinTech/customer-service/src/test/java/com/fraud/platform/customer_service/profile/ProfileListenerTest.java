package com.fraud.platform.customer_service.profile;

import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.amqp.ImmediateRequeueAmqpException;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.dao.TransientDataAccessResourceException;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/** Unit tests of the RabbitMQ listener: acknowledge, reject, retry, stop. ProfileUpdates is a mock. */
class ProfileListenerTest {
    private final JsonMapper json = JsonMapper.builder().build();
    private ProfileUpdates updates;
    private ProfileListener listener;

    @BeforeEach
    void setUp() {
        updates = mock(ProfileUpdates.class);
        listener = new ProfileListener(updates, json);
    }

    private Message message(String payloadDecision) {
        String body = """
            {"schema_version":1,"type":"transaction.evaluated","event_id":"%s","trace_id":"trace-l","occurred_at":"2026-12-01T10:00:00Z",
             "payload":{"customer_id":"C-7","transaction_id":"T-7","decision":"%s"}}""".formatted(UUID.randomUUID(), payloadDecision);
        return new Message(body.getBytes(StandardCharsets.UTF_8), new MessageProperties());
    }

    @Test
    void aValidEventIsAppliedOnce() {
        listener.receive(message("BLOCK"));
        verify(updates, times(1)).apply(any());
    }

    @Test
    void anInvalidEventIsRejectedWithoutRetryAndNeverApplied() {
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> listener.receive(message("MAYBE")));
        verifyNoInteractions(updates);
    }

    @Test
    void aRejectionFromTheUpdateIsNotRetried() {
        doThrow(new AmqpRejectAndDontRequeueException("Customer profile does not exist")).when(updates).apply(any());
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> listener.receive(message("REVIEW")));
        verify(updates, times(1)).apply(any());
    }

    @Test
    void aTemporaryDatabaseProblemIsRetriedUntilItWorks() {
        doThrow(new TransientDataAccessResourceException("database down")).doNothing().when(updates).apply(any());
        listener.receive(message("BLOCK"));   // waits about one second before the second attempt
        verify(updates, times(2)).apply(any());
    }

    @Test
    void whenTheServiceIsStoppingTheMessageGoesBackToTheQueue() {
        listener.stop();
        assertThrows(ImmediateRequeueAmqpException.class, () -> listener.receive(message("BLOCK")));
        verifyNoInteractions(updates);
    }

    @Test
    void anInterruptedListenerGivesTheMessageBack() {
        doThrow(new TransientDataAccessResourceException("database down")).when(updates).apply(any());
        Thread.currentThread().interrupt();
        try {
            assertThrows(ImmediateRequeueAmqpException.class, () -> listener.receive(message("BLOCK")));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();   // clear the flag so other tests are not affected
        }
    }
}
