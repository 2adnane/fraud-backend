package ma.antifraud.consumers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import jakarta.servlet.FilterChain;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.json.JsonMapper;

/** HTTP plumbing shared by the consumer services: trace ids, error bodies, pagination. */
class WebSupportTest {
    static final JsonMapper JSON = JsonMapper.builder().build();

    static void sample(String value) { }

    static MockHttpServletRequest request() {
        var request = new MockHttpServletRequest("GET", "/api/v1/things");
        request.setAttribute("traceId", "t-1");
        return request;
    }

    // ---- TraceIdFilter ----

    @Test
    void keepsAWellFormedIncomingTraceId() throws Exception {
        var request = new MockHttpServletRequest("GET", "/x");
        request.addHeader("X-Trace-Id", "abc-123_XYZ");
        var response = new MockHttpServletResponse();
        var seen = new AtomicReference<String>();
        FilterChain chain = (req, res) -> {
            seen.set(MDC.get("traceId"));
            assertThat(req.getAttribute("traceId")).isEqualTo("abc-123_XYZ");
        };

        new TraceIdFilter().doFilter(request, response, chain);

        assertThat(seen.get()).isEqualTo("abc-123_XYZ");
        assertThat(response.getHeader("X-Trace-Id")).isEqualTo("abc-123_XYZ");
        assertThat(response.getHeader("X-Served-By")).isNotBlank();
        assertThat(MDC.get("traceId")).isNull();
    }

    @Test
    void replacesAMissingOrUnsafeTraceIdWithAFreshOne() throws Exception {
        var unsafe = new String[] {null, "", "has space", "line\nbreak", "<script>", "a".repeat(65)};
        for (String incoming : unsafe) {
            var request = new MockHttpServletRequest("GET", "/x");
            if (incoming != null) request.addHeader("X-Trace-Id", incoming);
            var response = new MockHttpServletResponse();

            new TraceIdFilter().doFilter(request, response, (req, res) -> { });

            String trace = response.getHeader("X-Trace-Id");
            assertThat(trace).as("incoming=" + incoming).isNotEqualTo(incoming);
            assertThat(UUID.fromString(trace)).isNotNull();
        }
    }

    @Test
    void restoresThePreviousTraceIdAndCleansUpEvenWhenTheChainFails() throws Exception {
        MDC.put("traceId", "outer");
        try {
            var request = new MockHttpServletRequest("GET", "/x");
            request.addHeader("X-Trace-Id", "inner");
            FilterChain failing = (req, res) -> { throw new IllegalStateException("boom"); };

            assertThatThrownBy(() -> new TraceIdFilter().doFilter(request, new MockHttpServletResponse(), failing))
                .isInstanceOf(IllegalStateException.class);

            assertThat(MDC.get("traceId")).isEqualTo("outer");
        } finally {
            MDC.remove("traceId");
        }
    }

    // ---- SecurityErrors ----

    @Test
    void answers401WithABearerChallengeAndAJsonBody() throws Exception {
        var response = new MockHttpServletResponse();

        new SecurityErrors(JSON).commence(request(), response, new BadCredentialsException("internal detail"));

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Bearer");
        assertThat(response.getContentType()).startsWith("application/json");
        var body = JSON.readTree(response.getContentAsString());
        assertThat(body.path("status").intValue()).isEqualTo(401);
        assertThat(body.path("error").stringValue()).isEqualTo("UNAUTHORIZED");
        assertThat(body.path("path").stringValue()).isEqualTo("/api/v1/things");
        assertThat(body.path("traceId").stringValue()).isEqualTo("t-1");
        assertThat(response.getContentAsString()).doesNotContain("internal detail");
    }

    @Test
    void answers403WithoutAChallenge() throws Exception {
        var response = new MockHttpServletResponse();

        new SecurityErrors(JSON).handle(request(), response, new AccessDeniedException("internal detail"));

        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(response.getHeader("WWW-Authenticate")).isNull();
        var body = JSON.readTree(response.getContentAsString());
        assertThat(body.path("error").stringValue()).isEqualTo("FORBIDDEN");
        assertThat(response.getContentAsString()).doesNotContain("internal detail");
    }

    // ---- ApiExceptionHandler ----

    @Test
    void listsTheInvalidFieldsOfARequestBody() throws Exception {
        var target = new Object();
        var binding = new BeanPropertyBindingResult(target, "request");
        binding.addError(new FieldError("request", "amount", "must be positive"));
        binding.addError(new FieldError("request", "currency", "must not be blank"));
        var parameter = new MethodParameter(WebSupportTest.class.getDeclaredMethod("sample", String.class), 0);

        var response = new ApiExceptionHandler().fields(new MethodArgumentNotValidException(parameter, binding), request());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody().error()).isEqualTo("VALIDATION_ERROR");
        assertThat(response.getBody().details()).containsExactly("amount: must be positive", "currency: must not be blank");
        assertThat(response.getBody().traceId()).isEqualTo("t-1");
    }

    @Test
    void mapsEachFailureToTheRightStatusWithoutLeakingDetails() {
        var handler = new ApiExceptionHandler();

        var invalid = handler.invalid(request());
        assertThat(invalid.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(invalid.getBody().details()).isEmpty();

        var denied = handler.denied(request());
        assertThat(denied.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(denied.getBody().error()).isEqualTo("FORBIDDEN");

        var database = handler.database(request());
        assertThat(database.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(database.getBody().error()).isEqualTo("DATABASE_UNAVAILABLE");

        var spring = handler.other(new ResponseStatusException(HttpStatus.NOT_FOUND, "secret reason"), request());
        assertThat(spring.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(spring.getBody().error()).isEqualTo("HTTP_404");
        assertThat(spring.getBody().message()).doesNotContain("secret reason");

        var unexpected = handler.other(new IllegalStateException("password=hunter2"), request());
        assertThat(unexpected.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(unexpected.getBody().error()).isEqualTo("INTERNAL_ERROR");
        assertThat(unexpected.getBody().message()).doesNotContain("hunter2");
    }

    // ---- ResultPage ----

    @Test
    void computesTheNumberOfPages() {
        assertThat(new ResultPage<>(List.of(), 0, 10, 0).totalPages()).isZero();
        assertThat(new ResultPage<>(List.of(1), 0, 10, 1).totalPages()).isEqualTo(1);
        assertThat(new ResultPage<>(List.of(1), 0, 10, 10).totalPages()).isEqualTo(1);
        assertThat(new ResultPage<>(List.of(1), 0, 10, 11).totalPages()).isEqualTo(2);
        assertThat(new ResultPage<>(List.of(1), 0, 10, 11).totalElements()).isEqualTo(11);
    }

    @Test
    void validatesPageAndSize() {
        ResultPage.validate(0, 1, 100);
        ResultPage.validate(5, 100, 100);
        assertThatThrownBy(() -> ResultPage.validate(-1, 10, 100)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ResultPage.validate(0, 0, 100)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ResultPage.validate(0, 101, 100)).isInstanceOf(IllegalArgumentException.class);
    }
}
