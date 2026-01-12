package com.example.IAM1.service;

import com.example.IAM1.entity.OTP;
import com.example.IAM1.respository.OTPRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Optional;

@Service
public class TwoFactorService {

    private final OTPRepository otpRepository;
    private final SecureRandom random = new SecureRandom();
    private static final int OTP_EXPIRY_MINUTES = 5; // OTP hết hạn sau 5 phút
    private static final int MAX_OTP_PER_EMAIL = 3; // Tối đa 3 OTP chưa sử dụng

    @Autowired(required = false)
    private JavaMailSender mailSender;

    public TwoFactorService(OTPRepository otpRepository) {
        this.otpRepository = otpRepository;
    }

    /**
     * Tạo và gửi mã OTP qua email
     * @param email Email của user
     * @return Mã OTP đã tạo (hoặc null nếu lỗi)
     */
    public String generateAndSendOTP(String email) {
        if (email == null || email.trim().isEmpty()) {
            return null;
        }

        // Kiểm tra số lượng OTP chưa sử dụng
        long pendingOTPs = otpRepository.countByEmailAndUsedFalse(email);
        if (pendingOTPs >= MAX_OTP_PER_EMAIL) {
            System.out.println("[2FA] Too many pending OTPs for " + email);
            return null;
        }

        // Tạo mã OTP 6 chữ số
        String otpCode = generateOTPCode();

        // Tính thời gian hết hạn
        LocalDateTime expiresAt = LocalDateTime.now().plusMinutes(OTP_EXPIRY_MINUTES);

        // Lưu vào database
        OTP otp = new OTP(email, otpCode, expiresAt);
        otpRepository.save(otp);

        // Gửi email
        sendOTPEmail(email, otpCode);

        // Log ra console để debug
        System.out.println("[2FA] OTP generated for " + email + ": " + otpCode + " (expires at " + expiresAt.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")) + ")");

        return otpCode;
    }

    /**
     * Xác thực mã OTP
     * @param email Email của user
     * @param code Mã OTP cần xác thực
     * @return true nếu OTP hợp lệ, false nếu không
     */
    @Transactional
    public boolean verifyOTP(String email, String code) {
        if (email == null || code == null || code.trim().isEmpty()) {
            return false;
        }

        try {
            // Tìm OTP hợp lệ (chưa sử dụng và chưa hết hạn)
            Optional<OTP> otpOpt = otpRepository.findValidOTP(email, code.trim(), LocalDateTime.now());

            if (otpOpt.isEmpty()) {
                System.out.println("[2FA] Invalid OTP for " + email + ": " + code);
                return false;
            }

            OTP otp = otpOpt.get();

            // Đánh dấu OTP này là đã sử dụng
            otp.setUsed(true);
            otpRepository.save(otp);
            
            // Đánh dấu tất cả OTP khác của email này là đã sử dụng
            otpRepository.invalidateAllOTPsForEmail(email);

            System.out.println("[2FA] OTP verified successfully for " + email);
            return true;
        } catch (Exception e) {
            System.err.println("[2FA] Error verifying OTP: " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }

    /**
     * Tạo mã OTP ngẫu nhiên 6 chữ số
     */
    private String generateOTPCode() {
        int codeInt = 100000 + random.nextInt(900000);
        return String.valueOf(codeInt);
    }

    /**
     * Gửi email chứa mã OTP
     */
    private void sendOTPEmail(String to, String otpCode) {
        String subject = "Mã xác thực hai yếu tố (2FA)";
        String body = "Mã xác thực của bạn là: " + otpCode + "\n\n" +
                      "Mã này có hiệu lực trong " + OTP_EXPIRY_MINUTES + " phút.\n" +
                      "Nếu bạn không yêu cầu mã này, vui lòng bỏ qua email này.";

        if (mailSender != null) {
            try {
                SimpleMailMessage msg = new SimpleMailMessage();
                msg.setTo(to);
                msg.setSubject(subject);
                msg.setText(body);
                mailSender.send(msg);
                return;
            } catch (Exception ex) {
                System.err.println("[2FA] Failed to send OTP email: " + ex.getMessage());
            }
        }

        // Fallback: log to console if mailSender not configured
        System.out.println("[2FA] (no mail sender) To: " + to + " | Subject: " + subject + " | Body: " + body);
    }

    /**
     * Cleanup các OTP đã hết hạn (có thể gọi định kỳ)
     */
    public void cleanupExpiredOTPs() {
        otpRepository.deleteExpiredOTPs(LocalDateTime.now());
        System.out.println("[2FA] Cleaned up expired OTPs");
    }
}
