package ma.antifraud.risk.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import tools.jackson.databind.json.JsonMapper;

class SecurityErrorsTest {
    private final SecurityErrors errors = new SecurityErrors(JsonMapper.builder().build());
    private final JsonMapper json = JsonMapper.builder().build();

    @Test
    void anUnauthenticatedRequestGets401WithABearerChallengeAndAJsonBody() throws Exception {
        var request = new MockHttpServletRequest("GET", "/api/v1/review-cases");
        request.setAttribute("traceId", "trace-9");
        var response = new MockHttpServletResponse();

        errors.commence(request, response, new BadCredentialsException("jwt signature mismatch"));

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Bearer");
        assertThat(response.getContentType()).startsWith("application/json");
        var body = json.readTree(response.getContentAsString());
        assertThat(body.path("error").asString()).isEqualTo("UNAUTHORIZED");
        assertThat(body.path("status").asInt()).isEqualTo(401);
        assertThat(body.path("path").asString()).isEqualTo("/api/v1/review-cases");
        assertThat(body.path("traceId").asString()).isEqualTo("trace-9");
        assertThat(response.getContentAsString()).doesNotContain("signature");
    }

    @Test
    void anAuthenticatedButNotAllowedRequestGets403() throws Exception {
        var request = new MockHttpServletRequest("PUT", "/api/v1/decision-rules");
        var response = new MockHttpServletResponse();

        errors.handle(request, response, new AccessDeniedException("needs ROLE_ADMIN"));

        assertThat(response.getStatus()).isEqualTo(403);
        var body = json.readTree(response.getContentAsString());
        assertThat(body.path("error").asString()).isEqualTo("FORBIDDEN");
        assertThat(response.getContentAsString()).doesNotContain("ROLE_ADMIN");
    }
}
