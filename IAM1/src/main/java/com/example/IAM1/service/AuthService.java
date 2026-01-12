package com.example.IAM1.service;

import com.example.IAM1.entity.User;
import com.example.IAM1.entity.Activity;
import com.example.IAM1.respository.UserRepository;
import com.example.IAM1.respository.ActivityRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

import java.security.SecureRandom;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.Claims;
import java.util.Date;
import java.security.Key;
import java.util.List;
import java.util.stream.Collectors;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final ActivityRepository activityRepository;
    private final BCryptPasswordEncoder passwordEncoder =
            new BCryptPasswordEncoder();
    private final Map<String, String> resetCodes = new ConcurrentHashMap<>();
    private final Map<String, Long> resetExpiry = new ConcurrentHashMap<>();
    private final long RESET_TTL_MS = 10 * 60 * 1000L;
    private final SecureRandom random = new SecureRandom();
    private final int ACTIVITY_MAX = 50;

    @Autowired(required = false)
    private JavaMailSender mailSender;

    public AuthService(UserRepository userRepository, ActivityRepository activityRepository) {
        this.userRepository = userRepository;
        this.activityRepository = activityRepository;
    }

    public boolean register(String email, String password) {
        if (userRepository.existsByEmail(email)) {
            return false;
        }

        String hashedPassword = passwordEncoder.encode(password);
        User user = new User(email, hashedPassword);
        userRepository.save(user);

        return true;
    }
    public User login(String email, String password) {
        return userRepository.findByEmail(email)
                .filter(user -> passwordEncoder.matches(password, user.getPassword()))
                .orElse(null);
    }
    public boolean changePassword(User user, String oldPassword, String newPassword) {
        if (user == null) return false;
        if (!passwordEncoder.matches(oldPassword, user.getPassword())) {
            return false;
        }
        String hashed = passwordEncoder.encode(newPassword);
        user.setPassword(hashed);
        userRepository.save(user);
        return true;
    }
    public String createPasswordResetCode(String email) {
        var userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) return null;

        int codeInt = 100000 + random.nextInt(900000);
        String code = String.valueOf(codeInt);
        resetCodes.put(email, code);
        resetExpiry.put(email, System.currentTimeMillis() + RESET_TTL_MS);

        String subject = "Mã xác nhận đặt lại mật khẩu";
        String body = "Mã xác nhận đặt lại mật khẩu của bạn là: " + code + "\nMã có hiệu lực trong 10 phút.";

        sendEmail(email, subject, body);
        // also log for debug
        System.out.println("[AuthService] Password reset code for " + email + ": " + code);
        return code;
    }

    public boolean verifyResetCode(String email, String code) {
        if (email == null || code == null) return false;
        String stored = resetCodes.get(email);
        Long exp = resetExpiry.get(email);
        if (stored == null || exp == null) return false;
        if (System.currentTimeMillis() > exp) {
            resetCodes.remove(email);
            resetExpiry.remove(email);
            return false;
        }
        return stored.equals(code);
    }

    public boolean resetPasswordWithCode(String email, String code, String newPassword) {
        if (!verifyResetCode(email, code)) return false;
        var userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) return false;
        User user = userOpt.get();
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        resetCodes.remove(email);
        resetExpiry.remove(email);
        return true;
    }

    private void sendEmail(String to, String subject, String body) {
        if (mailSender != null) {
            try {
                SimpleMailMessage msg = new SimpleMailMessage();
                msg.setTo(to);
                msg.setSubject(subject);
                msg.setText(body);
                mailSender.send(msg);
                return;
            } catch (Exception ex) {
                System.err.println("[AuthService] Failed to send email: " + ex.getMessage());
            }
        }
        // Fallback: log to console if mailSender not configured
        System.out.println("[AuthService] (no mail sender) To: " + to + " | Subject: " + subject + " | Body: " + body);
    }

    private static final String SECRET_KEY = "thanh_ha_jwt_secret_key_2026_secure_length_32chars";
    private final Key signingKey = Keys.hmacShaKeyFor(SECRET_KEY.getBytes());
    private final long ACCESS_TOKEN_EXP_MS = 15 * 60 * 1000L; // 15 minutes
    private final long REFRESH_TOKEN_EXP_MS = 7L * 24 * 60 * 60 * 1000L; // 7 days
    private final Map<String, Long> refreshTokenExpiry = new ConcurrentHashMap<>();
    private final Map<String, String> refreshTokenToEmail = new ConcurrentHashMap<>();

    public String generateAccessToken(String email) {
        long now = System.currentTimeMillis();
        return Jwts.builder()
                .setSubject(email)
                .claim("type", "access")
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + ACCESS_TOKEN_EXP_MS))
                .signWith(signingKey, SignatureAlgorithm.HS256)
                .compact();
    }

    public String generateRefreshToken(String email) {
        long now = System.currentTimeMillis();
        String refreshToken = Jwts.builder()
                .setSubject(email)
                .claim("type", "refresh")
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + REFRESH_TOKEN_EXP_MS))
                .signWith(signingKey, SignatureAlgorithm.HS256)
                .compact();

        refreshTokenToEmail.put(refreshToken, email);
        refreshTokenExpiry.put(refreshToken, now + REFRESH_TOKEN_EXP_MS);
        return refreshToken;
    }
    public boolean validateAccessToken(String token) {
        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(signingKey)
                    .build()
                    .parseClaimsJws(token)
                    .getBody();
            String type = claims.get("type", String.class);
            return "access".equals(type) && claims.getExpiration().getTime() > System.currentTimeMillis();
        } catch (Exception ex) {
            return false;
        }
    }

    public String getEmailFromToken(String token) {
        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(signingKey)
                    .build()
                    .parseClaimsJws(token)
                    .getBody();
            return claims.getSubject();
        } catch (Exception ex) {
            return null;
        }
    }
    public String refreshAccessToken(String refreshToken) {
        try {
            // quick checks: signature/expiry
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(signingKey)
                    .build()
                    .parseClaimsJws(refreshToken)
                    .getBody();
            String type = claims.get("type", String.class);
            String email = claims.getSubject();
            Long storedExp = refreshTokenExpiry.get(refreshToken);
            String storedEmail = refreshTokenToEmail.get(refreshToken);
            if (!"refresh".equals(type) || email == null) return null;
            if (storedExp == null || storedEmail == null) return null; // token not issued / revoked
            if (System.currentTimeMillis() > storedExp) {
                // expired: remove
                refreshTokenExpiry.remove(refreshToken);
                refreshTokenToEmail.remove(refreshToken);
                return null;
            }
            return generateAccessToken(email);
        } catch (Exception ex) {
            return null;
        }
    }
    public void revokeRefreshToken(String refreshToken) {
        refreshTokenExpiry.remove(refreshToken);
        refreshTokenToEmail.remove(refreshToken);
    }
    public String generateToken(String username) {
        return generateAccessToken(username);
    }

    public void logActivity(String email, String action) {
        if (email == null) return;
        
        // Lưu vào database
        Activity activity = new Activity(email, action);
        activityRepository.save(activity);
        
        // Log ra console để debug
        String entry = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")) + " - " + action;
        System.out.println("[AuthService][Activity] " + email + " -> " + entry);
        
        // Giữ chỉ 50 activities mới nhất cho mỗi user (cleanup - chỉ khi cần)
        // Chỉ cleanup khi số lượng vượt quá ngưỡng để tránh query không cần thiết
        long count = activityRepository.countByEmail(email);
        if (count > ACTIVITY_MAX + 10) { // Chỉ cleanup khi vượt quá nhiều để tối ưu performance
            List<Activity> allActivities = activityRepository.findByEmailOrderByTimestampDesc(email);
            if (allActivities.size() > ACTIVITY_MAX) {
                List<Activity> toDelete = allActivities.subList(ACTIVITY_MAX, allActivities.size());
                activityRepository.deleteAll(toDelete);
            }
        }
    }
    
    public List<String> getUserActivities(String email) {
        // Query từ database, lấy tối đa ACTIVITY_MAX activities mới nhất (tối ưu với Pageable)
        Pageable pageable = PageRequest.of(0, ACTIVITY_MAX);
        List<Activity> activities = activityRepository.findByEmailOrderByTimestampDesc(email, pageable);
        
        // Convert Activity entities thành String format: "timestamp - action"
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        return activities.stream()
                .map(activity -> activity.getTimestamp().format(formatter) + " - " + activity.getAction())
                .collect(Collectors.toList());
    }
}
