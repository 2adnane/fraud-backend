package ma.antifraud.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import java.time.Duration;
import java.time.Instant;
import ma.antifraud.outbox.OutboxRelay;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** The scheduled jobs must never die on an error and must never delete anything unless a retention is set. */
class OutboxJobsTest {
    private final OutboxRelay relay = mock(OutboxRelay.class);

    @Test
    void publishRelaysOneBatch() {
        new OutboxJobs(relay, 0).publish();
        verify(relay).relayBatch();
    }

    @Test
    void publishSurvivesAFailureSoThatTheNextPollStillRuns() {
        doThrow(new IllegalStateException("broker down")).when(relay).relayBatch();
        var jobs = new OutboxJobs(relay, 0);

        jobs.publish();
        jobs.publish();

        verify(relay, org.mockito.Mockito.times(2)).relayBatch();
    }

    @Test
    void cleanupDeletesNothingWhileNoRetentionIsConfigured() {
        new OutboxJobs(relay, 0).cleanup();
        verifyNoInteractions(relay);
    }

    @Test
    void cleanupPurgesOnlyEventsOlderThanTheRetention() {
        var before = Instant.now();
        new OutboxJobs(relay, 7).cleanup();
        var after = Instant.now();

        var cutoff = ArgumentCaptor.forClass(Instant.class);
        verify(relay).purgePublishedBefore(cutoff.capture());
        assertThat(cutoff.getValue()).isBetween(before.minus(Duration.ofDays(7)), after.minus(Duration.ofDays(7)));
        verify(relay, never()).relayBatch();
    }

    @Test
    void cleanupSurvivesAFailure() {
        doThrow(new IllegalStateException("db down")).when(relay).purgePublishedBefore(any());
        new OutboxJobs(relay, 3).cleanup();
        verify(relay).purgePublishedBefore(any());
    }

    @Test
    void aNegativeRetentionIsRefused() {
        assertThatThrownBy(() -> new OutboxJobs(relay, -1)).isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("nonnegative");
    }
}
