package ma.antifraud.transaction.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import jakarta.servlet.FilterChain;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import ma.antifraud.transaction.evaluation.DecisionResponse;
import ma.antifraud.transaction.evaluation.EvaluationException;
import ma.antifraud.transaction.evaluation.EvaluationException.Code;
import ma.antifraud.transaction.evaluation.EvaluationRequest;
import ma.antifraud.transaction.evaluation.TransactionEvaluationService;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.json.JsonMapper;

/** HTTP edge of the transaction service: error mapping, trace ids, controller wiring and input limits. */
class WebLayerTest {
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");

    static void sample(String value) { }

    static MockHttpServletRequest request() {
        var request = new MockHttpServletRequest("POST", "/api/v1/transactions/evaluate");
        request.setAttribute("traceId", "t-1");
        return request;
    }

    // ---- ApiExceptionHandler ----

    @Test
    void mapsEachEvaluationFailureToItsHttpStatus() {
        var handler = new ApiExceptionHandler();
        var expected = Map.of(Code.CONFLICT, 409, Code.IN_PROGRESS, 409, Code.CUSTOMER_NOT_FOUND, 422,
            Code.CUSTOMER_UNAVAILABLE, 503, Code.RISK_UNAVAILABLE, 503, Code.INVALID_RISK_RESPONSE, 502);
        for (Code code : Code.values()) {
            var response = handler.evaluation(new EvaluationException(code), request());
            assertThat(response.getStatusCode().value()).as(code.name()).isEqualTo(expected.get(code));
            assertThat(response.getBody().error()).isEqualTo(code.name());
            assertThat(response.getBody().traceId()).isEqualTo("t-1");
            assertThat(response.getHeaders().getFirst("Retry-After")).as(code.name())
                .isEqualTo(code == Code.IN_PROGRESS ? "1" : null);
        }
    }

    @Test
    void listsTheInvalidFieldsOfARequestBody() throws Exception {
        var binding = new BeanPropertyBindingResult(new Object(), "body");
        binding.addError(new FieldError("body", "amount", "must be greater than 0"));
        var parameter = new MethodParameter(WebLayerTest.class.getDeclaredMethod("sample", String.class), 0);

        var response = new ApiExceptionHandler().fields(new MethodArgumentNotValidException(parameter, binding), request());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody().error()).isEqualTo("VALIDATION_ERROR");
        assertThat(response.getBody().details()).containsExactly("amount: must be greater than 0");
    }

    @Test
    void mapsOtherFailuresWithoutLeakingDetails() {
        var handler = new ApiExceptionHandler();

        assertThat(handler.invalid(request()).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(handler.denied(request()).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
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

    // ---- SecurityErrors ----

    @Test
    void answersUnauthenticatedWith401AndAForbiddenCallerWith403() throws Exception {
        var errors = new SecurityErrors(JSON);

        var unauthorized = new MockHttpServletResponse();
        errors.commence(request(), unauthorized, new BadCredentialsException("internal detail"));
        assertThat(unauthorized.getStatus()).isEqualTo(401);
        assertThat(unauthorized.getHeader("WWW-Authenticate")).isEqualTo("Bearer");
        assertThat(JSON.readTree(unauthorized.getContentAsString()).path("error").stringValue()).isEqualTo("UNAUTHORIZED");
        assertThat(unauthorized.getContentAsString()).doesNotContain("internal detail");

        var forbidden = new MockHttpServletResponse();
        errors.handle(request(), forbidden, new AccessDeniedException("internal detail"));
        assertThat(forbidden.getStatus()).isEqualTo(403);
        assertThat(forbidden.getHeader("WWW-Authenticate")).isNull();
        assertThat(JSON.readTree(forbidden.getContentAsString()).path("error").stringValue()).isEqualTo("FORBIDDEN");
        assertThat(forbidden.getContentAsString()).doesNotContain("internal detail");
    }

    // ---- TraceIdFilter ----

    @Test
    void keepsAWellFormedTraceIdAndCleansTheLogContext() throws Exception {
        var request = new MockHttpServletRequest("GET", "/x");
        request.addHeader("X-Trace-Id", "abc-123_XYZ");
        var response = new MockHttpServletResponse();
        var seen = new AtomicReference<String>();
        FilterChain chain = (req, res) -> seen.set(MDC.get("traceId"));

        new TraceIdFilter().doFilter(request, response, chain);

        assertThat(seen.get()).isEqualTo("abc-123_XYZ");
        assertThat(request.getAttribute("traceId")).isEqualTo("abc-123_XYZ");
        assertThat(response.getHeader("X-Trace-Id")).isEqualTo("abc-123_XYZ");
        assertThat(response.getHeader("X-Served-By")).isNotBlank();
        assertThat(MDC.get("traceId")).isNull();
    }

    @Test
    void replacesAMissingOrUnsafeTraceId() throws Exception {
        for (String incoming : new String[] {null, "", "has space", "line\nbreak", "<script>", "a".repeat(65)}) {
            var request = new MockHttpServletRequest("GET", "/x");
            if (incoming != null) request.addHeader("X-Trace-Id", incoming);
            var response = new MockHttpServletResponse();

            new TraceIdFilter().doFilter(request, response, (req, res) -> { });

            assertThat(UUID.fromString(response.getHeader("X-Trace-Id"))).as("incoming=" + incoming).isNotNull();
        }
    }

    @Test
    void restoresThePreviousLogContextEvenWhenTheChainFails() {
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

    // ---- TransactionController ----

    @Test
    void theControllerBuildsTheRequestAndPassesTheKeyAndTraceId() {
        var evaluations = mock(TransactionEvaluationService.class);
        var queries = mock(TransactionQueries.class);
        var expected = new DecisionResponse("TX-1", DecisionResponse.Decision.APPROVE, 0.02, 0.1, "m-1",
            DecisionResponse.Reason.LOW_RISK);
        var body = new TransactionController.EvaluateBody("TX-1", "C-1", new BigDecimal("42"), "MAD", NOW, Map.of("V1", -1.0));
        var built = new EvaluationRequest("TX-1", "C-1", new BigDecimal("42"), "MAD", NOW, Map.of("V1", -1.0));
        when(evaluations.evaluate("key-1", built, "t-1")).thenReturn(expected);

        var response = new TransactionController(evaluations, queries).evaluate("key-1", body, request());

        assertThat(response).isEqualTo(expected);
        verify(evaluations).evaluate("key-1", built, "t-1");
        verifyNoInteractions(queries);
    }

    @Test
    void theControllerRefusesABodyThatBreaksTheDomainRulesEvenIfValidationWasSkipped() {
        var evaluations = mock(TransactionEvaluationService.class);
        var body = new TransactionController.EvaluateBody("TX-1", "C-1", new BigDecimal("-5"), "MAD", NOW, Map.of("V1", -1.0));

        assertThatThrownBy(() -> new TransactionController(evaluations, mock(TransactionQueries.class))
            .evaluate("key-1", body, request())).isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(evaluations);
    }

    @Test
    void theControllerDelegatesReadsToTheQueries() {
        var evaluations = mock(TransactionEvaluationService.class);
        var queries = mock(TransactionQueries.class);
        var view = new TransactionQueries.TransactionView("TX-1", "C-1", BigDecimal.ONE, "MAD", NOW,
            TransactionQueries.Status.RECEIVED, NOW, null, null);
        var page = new TransactionQueries.TransactionPage(java.util.List.of(view), 0, 20, 1, 1);
        when(queries.get("TX-1")).thenReturn(view);
        when(queries.list(TransactionQueries.Status.EVALUATED, "C-1", 2, 5)).thenReturn(page);
        var controller = new TransactionController(evaluations, queries);

        assertThat(controller.get("TX-1")).isSameAs(view);
        assertThat(controller.list(TransactionQueries.Status.EVALUATED, "C-1", 2, 5)).isSameAs(page);
        verifyNoInteractions(evaluations);
    }

    // ---- TransactionQueries input limits (checked before any database access) ----

    @Test
    void theListQueryRefusesBadPagingAndBadCustomerIdsBeforeTouchingTheDatabase() {
        var jdbc = mock(JdbcTemplate.class);
        var queries = new TransactionQueries(jdbc, JSON, 100);

        assertThatThrownBy(() -> queries.list(null, null, -1, 10)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> queries.list(null, null, 0, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> queries.list(null, null, 0, 101)).isInstanceOf(IllegalArgumentException.class);
        for (String customer : new String[] {"", "x", "C-", "C-12345678901", "c-1", "C-1; DROP TABLE transactions", "C-1\n"}) {
            assertThatThrownBy(() -> queries.list(null, customer, 0, 10)).as(customer)
                .isInstanceOf(IllegalArgumentException.class);
        }
        verifyNoInteractions(jdbc);
    }

    @Test
    void theQueriesRefuseAnUnusablePageLimit() {
        var jdbc = mock(JdbcTemplate.class);
        assertThatThrownBy(() -> new TransactionQueries(jdbc, JSON, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TransactionQueries(jdbc, JSON, -5)).isInstanceOf(IllegalArgumentException.class);
        new TransactionQueries(jdbc, JSON, 1);
    }
}
