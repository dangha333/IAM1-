package com.example.IAM1.Controller;

import com.example.IAM1.entity.User;
import com.example.IAM1.respository.UserRepository;
import com.example.IAM1.service.AuthService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.List;
import java.util.Optional;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    @Autowired
    private AuthService authService;

    @Autowired
    private UserRepository userRepository;

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        String password = body.get("password");
        if (email == null || password == null) return ResponseEntity.badRequest().body(Map.of("error", "email/password required"));
        boolean ok = authService.register(email, password);
        if (!ok) return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "email already exists"));
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("message", "registered"));
    }
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> body) {
        System.out.println("Đã nhận được request login!");
        String email = body.get("email");
        System.out.println("Email nhận được: " + email);
        String password = body.get("password");
        if (email == null || password == null) return ResponseEntity.badRequest().body(Map.of("error", "email/password required"));
        User user = authService.login(email, password);
        if (user == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid credentials"));
        String access = authService.generateAccessToken(email);
        String refresh = authService.generateRefreshToken(email);
        // Log tokens to console for debugging
        System.out.println("[AuthController] login tokens -> access: " + access + " | refresh: " + refresh);
        authService.logActivity(email, "login");
        return ResponseEntity.ok(Map.of("accessToken", access, "refreshToken", refresh, "email", email));
    }
    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody Map<String, String> body) {
        String refresh = body.get("refreshToken");
        if (refresh == null) return ResponseEntity.badRequest().body(Map.of("error", "refreshToken required"));
        String newAccess = authService.refreshAccessToken(refresh);
        if (newAccess == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid refresh token"));
        // Log refreshed access token
        System.out.println("[AuthController] refreshed access token -> " + newAccess);
        return ResponseEntity.ok(Map.of("accessToken", newAccess));
    }

    @PostMapping("/request-reset")
    public ResponseEntity<?> requestReset(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        if (email == null) return ResponseEntity.badRequest().body(Map.of("error", "email required"));
        String code = authService.createPasswordResetCode(email);
        if (code == null) return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "email not found"));
        return ResponseEntity.ok(Map.of("message", "reset code sent"));
    }

    @PostMapping("/verify-reset")
    public ResponseEntity<?> verifyReset(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        String code = body.get("code");
        String newPassword = body.get("newPassword");
        if (email == null || code == null || newPassword == null) return ResponseEntity.badRequest().body(Map.of("error", "email/code/newPassword required"));
        boolean ok = authService.resetPasswordWithCode(email, code, newPassword);
        if (!ok) return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", "invalid code or email"));
        authService.logActivity(email, "password_reset_via_code");
        return ResponseEntity.ok(Map.of("message", "password reset"));
    }

    @PutMapping("/change-password")
    public ResponseEntity<?> changePassword(@RequestHeader(value = "Authorization", required = false) String authHeader,
                                            @RequestBody Map<String, String> body) {
        String oldPassword = body.get("oldPassword");
        String newPassword = body.get("newPassword");
        if (oldPassword == null || newPassword == null) return ResponseEntity.badRequest().body(Map.of("error", "oldPassword/newPassword required"));
        if (authHeader == null || !authHeader.startsWith("Bearer ")) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "missing token"));
        String token = authHeader.substring(7);
        if (!authService.validateAccessToken(token)) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid token"));
        String email = authService.getEmailFromToken(token);
        Optional<User> uOpt = userRepository.findByEmail(email);
        if (uOpt.isEmpty()) return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "user not found"));
        boolean ok = authService.changePassword(uOpt.get(), oldPassword, newPassword);
        if (!ok) return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", "old password incorrect or other error"));
        authService.logActivity(email, "change_password");
        return ResponseEntity.ok(Map.of("message", "password changed"));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestBody Map<String, String> body) {
        String refresh = body.get("refreshToken");
        if (refresh == null) return ResponseEntity.badRequest().body(Map.of("error", "refreshToken required"));
        authService.revokeRefreshToken(refresh);
        // optional: log logout by email if available
        String email = authService.getEmailFromToken(refresh);
        if (email != null) authService.logActivity(email, "logout");
        return ResponseEntity.ok(Map.of("message", "logged out"));
    }

    @GetMapping("/activities")
    public ResponseEntity<?> activities(@RequestHeader(value = "Authorization", required = false) String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "missing token"));
        String token = authHeader.substring(7);
        if (!authService.validateAccessToken(token)) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid token"));
        String email = authService.getEmailFromToken(token);
        List<String> acts = authService.getUserActivities(email);
        return ResponseEntity.ok(Map.of("email", email, "activities", acts));
    }
}
