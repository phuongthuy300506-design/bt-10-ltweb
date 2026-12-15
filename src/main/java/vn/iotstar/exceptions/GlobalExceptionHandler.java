package vn.iotstar.exceptions;

import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.util.stream.Collectors;

@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(Exception.class)
    public ProblemDetail handleSecurityException(Exception exception) {
        if (exception instanceof BadCredentialsException) {
            return createProblemDetail(401, exception.getMessage(), "The username or password is incorrect");
        }

        if (exception instanceof UsernameNotFoundException) {
            return createProblemDetail(401, exception.getMessage(), "The user account no longer exists");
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

        if (exception instanceof IllegalArgumentException || exception instanceof HttpMessageNotReadableException) {
            return createProblemDetail(400, exception.getMessage(), "Invalid request payload or argument");
        }

        if (exception instanceof NoResourceFoundException) {
            return createProblemDetail(404, exception.getMessage(), "Requested resource was not found");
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
