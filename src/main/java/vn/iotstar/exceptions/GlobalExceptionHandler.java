package vn.iotstar.exceptions;

import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.stream.Collectors;

@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(Exception.class)
    public ProblemDetail handleSecurityException(Exception exception) {
        if (exception instanceof BadCredentialsException) {
            return createProblemDetail(401, exception.getMessage(), "The username or password is incorrect");
        }

        if (exception instanceof AccountStatusException) {
            return createProblemDetail(403, exception.getMessage(), "The account is locked");
        }

        if (exception instanceof AccessDeniedException) {
            return createProblemDetail(403, exception.getMessage(), "You are not authorized to access this resource");
        }

        if (exception instanceof InvalidJwtTokenException) {
            return createProblemDetail(401, exception.getMessage(), "The JWT signature or token is invalid");
        }

        if (exception instanceof JwtTokenExpiredException) {
            return createProblemDetail(401, exception.getMessage(), "The JWT token has expired");
        }

        if (exception instanceof TokenRefreshException) {
            return createProblemDetail(403, exception.getMessage(), "The refresh token is invalid, expired, or revoked");
        }

        if (exception instanceof IllegalArgumentException) {
            return createProblemDetail(400, exception.getMessage(), "Invalid request argument");
        }

        if (exception instanceof MethodArgumentNotValidException validationException) {
            String details = validationException.getBindingResult().getFieldErrors().stream()
                    .map(err -> err.getField() + ": " + err.getDefaultMessage())
                    .collect(Collectors.joining("; "));
            return createProblemDetail(400, details, "Validation failed");
        }

        return createProblemDetail(500, exception.getMessage(), "Unknown internal server error.");
    }

    private ProblemDetail createProblemDetail(int status, String detail, String description) {
        ProblemDetail errorDetail = ProblemDetail.forStatusAndDetail(HttpStatusCode.valueOf(status), detail);
        errorDetail.setProperty("description", description);
        return errorDetail;
    }
}
