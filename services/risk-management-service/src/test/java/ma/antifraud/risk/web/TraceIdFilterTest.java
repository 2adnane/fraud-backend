package ma.antifraud.risk.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class TraceIdFilterTest {
    private final TraceIdFilter filter = new TraceIdFilter();

    @AfterEach
    void cleanMdc() {
        MDC.remove("traceId");
    }

    private String run(String header, AtomicReference<String> seenInMdc, MockHttpServletRequest request,
            MockHttpServletResponse response) throws Exception {
        if (header != null) request.addHeader("X-Trace-Id", header);
        filter.doFilter(request, response, (req, res) -> seenInMdc.set(MDC.get("traceId")));
        return response.getHeader("X-Trace-Id");
    }

    @Test
    void keepsAValidIncomingTraceIdEverywhere() throws Exception {
        var request = new MockHttpServletRequest();
        var response = new MockHttpServletResponse();
        var seen = new AtomicReference<String>();

        assertThat(run("abc_DEF-123", seen, request, response)).isEqualTo("abc_DEF-123");
        assertThat(request.getAttribute("traceId")).isEqualTo("abc_DEF-123");
        assertThat(seen.get()).isEqualTo("abc_DEF-123");
    }

    @Test
    void replacesAMissingOrUnsafeTraceId() throws Exception {
        for (String incoming : new String[] {null, "", "bad id", "x".repeat(65), "a;b", "<script>alert(1)</script>"}) {
            var request = new MockHttpServletRequest();
            var response = new MockHttpServletResponse();
            var seen = new AtomicReference<String>();

            String trace = run(incoming, seen, request, response);

            assertThat(UUID.fromString(trace)).as("replacement for [%s]", incoming).isNotNull();
            assertThat(request.getAttribute("traceId")).isEqualTo(trace);
            assertThat(seen.get()).isEqualTo(trace);
        }
    }

    @Test
    void removesTheTraceIdFromTheLogContextAfterTheRequest() throws Exception {
        run("trace-1", new AtomicReference<>(), new MockHttpServletRequest(), new MockHttpServletResponse());
        assertThat(MDC.get("traceId")).isNull();
    }

    @Test
    void restoresAPreviousTraceIdInTheLogContext() throws Exception {
        MDC.put("traceId", "outer");
        run("inner-1", new AtomicReference<>(), new MockHttpServletRequest(), new MockHttpServletResponse());
        assertThat(MDC.get("traceId")).isEqualTo("outer");
    }
}
