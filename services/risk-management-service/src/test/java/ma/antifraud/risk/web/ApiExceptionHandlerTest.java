package ma.antifraud.risk.web;

import static org.assertj.core.api.Assertions.assertThat;

import ma.antifraud.risk.review.ReviewException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.server.ResponseStatusException;

/** Every error answer must be a small JSON body with a stable code and never an internal message. */
class ApiExceptionHandlerTest {
    private final ApiExceptionHandler handler = new ApiExceptionHandler();
    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/review-cases/7");

    private ApiError body(org.springframework.http.ResponseEntity<ApiError> response, int status, String code) {
        assertThat(response.getStatusCode().value()).isEqualTo(status);
        var error = response.getBody();
        assertThat(error).isNotNull();
        assertThat(error.status()).isEqualTo(status);
        assertThat(error.error()).isEqualTo(code);
        assertThat(error.path()).isEqualTo("/api/v1/review-cases/7");
        assertThat(error.timestamp()).isNotNull();
        return error;
    }

    @Test
    void mapsEveryReviewErrorCodeToItsHttpStatus() {
        var expected = new java.util.LinkedHashMap<ReviewException.Code, Integer>();
        expected.put(ReviewException.Code.NOT_FOUND, 404);
        expected.put(ReviewException.Code.NOT_OWNER, 403);
        expected.put(ReviewException.Code.INVALID_COMMENT, 400);
        expected.put(ReviewException.Code.COMMENT_POLICY_UNAVAILABLE, 503);
        expected.put(ReviewException.Code.CASE_CLOSED, 409);
        expected.put(ReviewException.Code.ALREADY_CLAIMED, 409);
        expected.put(ReviewException.Code.NOT_ASSIGNED, 409);
        expected.put(ReviewException.Code.CONFLICT, 409);
        assertThat(expected).hasSize(ReviewException.Code.values().length);
        expected.forEach((code, status) ->
            body(handler.review(new ReviewException(code), request), status, code.name()));
    }

    @Test
    void reportsMissingRulesAsUnavailable() {
        body(handler.rules(request), 503, "RULES_UNAVAILABLE");
    }

    @Test
    void reportsAnInvalidModelAnswerAsABadGatewayWithoutItsDetails() {
        var error = body(handler.prediction(request), 502, "INVALID_ML_RESPONSE");
        assertThat(error.message()).isEqualTo("Invalid inference response");
    }

    @Test
    void reportsBadRequestsWithoutEchoingTheValues() {
        var error = body(handler.invalid(request), 400, "VALIDATION_ERROR");
        assertThat(error.message()).isEqualTo("Invalid request values or body");
        assertThat(error.details()).isEmpty();
    }

    @Test
    void reportsDeniedAccessAsForbidden() {
        body(handler.denied(request), 403, "FORBIDDEN");
    }

    @Test
    void hidesDatabaseFailureDetails() {
        var error = body(handler.database(request), 503, "DATABASE_UNAVAILABLE");
        assertThat(error.message()).isEqualTo("Database operation unavailable");
    }

    @Test
    void keepsTheStatusOfSpringHttpErrorsButNotTheirMessage() {
        var error = body(handler.other(new ResponseStatusException(HttpStatus.METHOD_NOT_ALLOWED, "secret detail"), request),
            405, "HTTP_405");
        assertThat(error.message()).isEqualTo("Request could not be processed");
    }

    @Test
    void anyOtherFailureIsAnOpaqueInternalError() {
        var error = body(handler.other(new IllegalStateException("password=hunter2"), request), 500, "INTERNAL_ERROR");
        assertThat(error.message()).isEqualTo("Unexpected error").doesNotContain("hunter2");
        assertThat(error.details()).isEmpty();
    }

    @Test
    void theErrorCarriesTheTraceIdOfTheRequest() {
        request.setAttribute("traceId", "trace-123");
        assertThat(body(handler.denied(request), 403, "FORBIDDEN").traceId()).isEqualTo("trace-123");
    }
}
