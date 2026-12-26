package ma.antifraud.risk.review;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

/** Comments are an allowlist, so an analyst can never write free text (and so personal data) into a case. */
class ReviewCommentPolicyTest {
    private static ReviewException.Code codeOf(Runnable action) {
        try {
            action.run();
        } catch (ReviewException ex) {
            return ex.code();
        }
        return null;
    }

    @Test
    void normalizeTrimsTheComment() {
        assertThat(ReviewCommentPolicy.normalize("  FRAUD_CONFIRMED  ")).isEqualTo("FRAUD_CONFIRMED");
        assertThat(ReviewCommentPolicy.normalize("x".repeat(500))).hasSize(500);
    }

    @Test
    void normalizeRejectsMissingBlankTooLongOrControlCharacterComments() {
        for (String bad : new String[] {null, "", "   ", "x".repeat(501), "a\nb", "a\u0000b", "a\tb"}) {
            assertThat(codeOf(() -> ReviewCommentPolicy.normalize(bad))).as("comment [%s]", bad)
                .isEqualTo(ReviewException.Code.INVALID_COMMENT);
        }
    }

    @Test
    void onlyConfiguredCommentsAreAllowed() {
        var policy = new ReviewCommentPolicy(" CUSTOMER_CONFIRMED , FRAUD_CONFIRMED,, ");

        policy.requireAllowed("CUSTOMER_CONFIRMED");
        policy.requireAllowed("FRAUD_CONFIRMED");
        assertThat(codeOf(() -> policy.requireAllowed("customer_confirmed"))).isEqualTo(ReviewException.Code.INVALID_COMMENT);
        assertThat(codeOf(() -> policy.requireAllowed("call me on 0600000000"))).isEqualTo(ReviewException.Code.INVALID_COMMENT);
    }

    @Test
    void withoutAnyConfiguredCommentNothingCanBeClosed() {
        for (String configured : new String[] {"", "  ", " , ,"}) {
            var policy = new ReviewCommentPolicy(configured);
            assertThat(codeOf(() -> policy.requireAllowed("FRAUD_CONFIRMED"))).as("config [%s]", configured)
                .isEqualTo(ReviewException.Code.COMMENT_POLICY_UNAVAILABLE);
        }
    }

    @Test
    void theExceptionOnlyCarriesItsCode() {
        var error = new ReviewException(ReviewException.Code.NOT_OWNER);
        assertThat(error.code()).isEqualTo(ReviewException.Code.NOT_OWNER);
        assertThat(error).hasMessage("NOT_OWNER");
        assertThatThrownBy(() -> { throw error; }).isInstanceOf(RuntimeException.class);
    }
}
