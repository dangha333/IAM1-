package com.example.IAM1.Controller;

import com.example.IAM1.entity.User;
import com.example.IAM1.service.AuthService;
import com.example.IAM1.service.TwoFactorService;
import com.example.IAM1.service.EmailService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Map;
import java.util.List;

public class AuthController {

    @Autowired
    private AuthService authService;

    @Autowired
    private TwoFactorService twoFactorService;

    @Autowired
    private EmailService emailService;

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        String password = body.get("password");
        if (email == null || password == null) return ResponseEntity.badRequest().body(Map.of("error", "email/password required"));
        boolean ok = authService.register(email, password);
        if (!ok) return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "email already exists"));
        
        // Gửi email xác nhận đăng ký
        emailService.sendRegistrationConfirmation(email);
        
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
        String otpCode = twoFactorService.generateAndSendOTP(email);
        if (otpCode == null) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "failed to send OTP"));
        }
        
        authService.logActivity(email, "login_step1_otp_sent");
        return ResponseEntity.ok(Map.of(
            "message", "OTP sent to email",
            "email", email,
            "requiresOTP", true
        ));
    }
    
    @PostMapping("/verify-otp")
    public ResponseEntity<?> verifyOTP(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        String otpCode = body.get("otpCode");
        
        if (email == null || otpCode == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "email and otpCode required"));
        }
        boolean isValid = twoFactorService.verifyOTP(email, otpCode);
        
        if (!isValid) {
            authService.logActivity(email, "login_step2_otp_invalid");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid or expired OTP"));
        }
        String access = authService.generateAccessToken(email);
        String refresh = authService.generateRefreshToken(email);
        
        System.out.println("[AuthController] 2FA login tokens -> access: " + access + " | refresh: " + refresh);
        authService.logActivity(email, "login_success_2fa");
        
        return ResponseEntity.ok(Map.of(
            "accessToken", access,
            "refreshToken", refresh,
            "email", email,
            "message", "Login successful"
        ));
    }
    
    @PostMapping("/resend-otp")
    public ResponseEntity<?> resendOTP(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        if (email == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "email required"));
        }
        
        String otpCode = twoFactorService.generateAndSendOTP(email);
        if (otpCode == null) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "failed to resend OTP"));
        }
        
        return ResponseEntity.ok(Map.of("message", "OTP resent successfully", "email", email));
    }
    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody Map<String, String> body) {
        String refresh = body.get("refreshToken");
        if (refresh == null) return ResponseEntity.badRequest().body(Map.of("error", "refreshToken required"));
        String newAccess = authService.refreshAccessToken(refresh);
        if (newAccess == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid refresh token"));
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

    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestBody Map<String, String> body) {
        String refresh = body.get("refreshToken");
        if (refresh == null) return ResponseEntity.badRequest().body(Map.of("error", "refreshToken required"));
        authService.revokeRefreshToken(refresh);
        String email = authService.getEmailFromToken(refresh);
        if (email != null) authService.logActivity(email, "logout");
        return ResponseEntity.ok(Map.of("message", "logged out"));
    }

    @GetMapping("/activities")
    public ResponseEntity<?> activities() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || auth.getName() == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "missing/invalid token"));
        String email = auth.getName();
        List<String> acts = authService.getUserActivities(email);
        return ResponseEntity.ok(Map.of("email", email, "activities", acts));
    }
}
