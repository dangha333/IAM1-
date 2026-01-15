package com.example.IAM1.filter;

import com.example.IAM1.service.AuthService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final AuthService authService;

    public JwtAuthenticationFilter(AuthService authService) {
        this.authService = authService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        // Try to get token from Authorization header
        String token = null;
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            token = authHeader.substring(7);
        }

        // Fallback to request parameter (e.g., accessToken in form submissions)
        if (token == null || token.isEmpty()) {
            String param = request.getParameter("accessToken");
            if (param != null && !param.isBlank()) token = param;
        }

        // Fallback to cookie named AUTH_TOKEN
        if (token == null || token.isEmpty()) {
            Cookie[] cookies = request.getCookies();
            if (cookies != null) {
                for (Cookie c : cookies) {
                    if ("AUTH_TOKEN".equals(c.getName()) && c.getValue() != null && !c.getValue().isBlank()) {
                        token = c.getValue();
                        break;
                    }
                }
            }
        }

        // Fallback to session (for server-side redirects)
        if (token == null || token.isEmpty()) {
            HttpSession session = request.getSession(false);
            if (session != null) {
                Object sessionToken = session.getAttribute("accessToken");
                if (sessionToken != null && sessionToken instanceof String) {
                    token = (String) sessionToken;
                }
            }
        }

        // Validate token and set authentication
        if (token != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            try {
                if (authService.validateAccessToken(token)) {
                    String email = authService.getEmailFromToken(token);
                    if (email != null) {
                        UsernamePasswordAuthenticationToken auth =
                                new UsernamePasswordAuthenticationToken(email, null, Collections.emptyList());
                        SecurityContextHolder.getContext().setAuthentication(auth);
                    }
                }
            } catch (Exception ignored) {
                // Leave security context unauthenticated on error
            }
        }

        filterChain.doFilter(request, response);
    }
}
