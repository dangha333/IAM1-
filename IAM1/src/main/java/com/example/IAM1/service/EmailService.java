package com.example.IAM1.service;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class EmailService {

    @Autowired(required = false)
    private JavaMailSender mailSender;

    /**
     * Gửi email
     * @param to Email người nhận
     * @param subject Tiêu đề email
     * @param body Nội dung email
     * @return true nếu gửi thành công, false nếu không
     */
    public boolean sendEmail(String to, String subject, String body) {
        if (mailSender == null) {
            System.out.println("[EmailService] (no mail sender) To: " + to + " | Subject: " + subject + " | Body: " + body);
            return false;
        }

        try {
            SimpleMailMessage msg = new SimpleMailMessage();
            msg.setTo(to);
            msg.setSubject(subject);
            msg.setText(body);
            mailSender.send(msg);
            System.out.println("[EmailService] Email sent successfully to: " + to);
            return true;
        } catch (Exception ex) {
            System.err.println("[EmailService] Failed to send email: " + ex.getMessage());
            ex.printStackTrace();
            return false;
        }
    }

    public void sendRegistrationConfirmation(String email) {
        String subject = "Chào mừng bạn đến với IAM1";
        String body = "Xin chào,\n\n" +
                      "Cảm ơn bạn đã đăng ký tài khoản tại IAM1!\n\n" +
                      "Thông tin tài khoản:\n" +
                      "- Email: " + email + "\n\n" +
                      "Bạn có thể đăng nhập ngay bây giờ để sử dụng các dịch vụ của chúng tôi.\n\n" +
                      "Nếu bạn không phải là người đăng ký tài khoản này, vui lòng bỏ qua email này.\n\n" +
                      "Trân trọng,\n" +
                      "Đội ngũ IAM1";
        
        sendEmail(email, subject, body);
    }

    public void sendProfileUpdateNotification(String email, String name) {
        String subject = "Thông báo: Thông tin cá nhân đã được cập nhật";
        String body = "Xin chào " + (name != null ? name : "bạn") + ",\n\n" +
                      "Thông tin cá nhân của bạn đã được cập nhật thành công.\n\n" +
                      "Nếu bạn không thực hiện thay đổi này, vui lòng:\n" +
                      "1. Đăng nhập vào tài khoản ngay lập tức\n" +
                      "2. Đổi mật khẩu\n" +
                      "3. Liên hệ với chúng tôi nếu cần hỗ trợ\n\n" +
                      "Trân trọng,\n" +
                      "Đội ngũ IAM1";
        
        sendEmail(email, subject, body);
    }

    /**
     * Gửi email thông báo đổi mật khẩu
     */
    public void sendPasswordChangeNotification(String email, String name) {
        String subject = "Thông báo: Mật khẩu đã được thay đổi";
        String body = "Xin chào " + (name != null ? name : "bạn") + ",\n\n" +
                      "Mật khẩu tài khoản của bạn đã được thay đổi thành công.\n\n" +
                      "Thông tin:\n" +
                      "- Email: " + email + "\n" +
                      "- Thời gian: " + java.time.LocalDateTime.now().format(java.time.format.DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")) + "\n\n" +
                      "Nếu bạn không thực hiện thay đổi này, vui lòng:\n" +
                      "1. Sử dụng tính năng 'Quên mật khẩu' ngay lập tức\n" +
                      "2. Liên hệ với chúng tôi để được hỗ trợ\n\n" +
                      "Trân trọng,\n" +
                      "Đội ngũ IAM1";
        
        sendEmail(email, subject, body);
    }
}
