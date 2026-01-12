package com.example.IAM1.Controller;

import com.example.IAM1.service.AuthService;
import com.example.IAM1.service.EmailService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class RegisterController {

    private final AuthService authService;
    private final EmailService emailService;

    public RegisterController(AuthService authService, EmailService emailService) {
        this.authService = authService;
        this.emailService = emailService;
    }

    @GetMapping("/register")
    public String showRegisterForm() {
        return "register";
    }

    @PostMapping("/register")
    public String register(
            @RequestParam String email,
            @RequestParam String password,
            Model model,
            RedirectAttributes redirectAttributes
    ) {
        boolean success = authService.register(email, password);

        if (success) {
            authService.logActivity(email, "REGISTER_SUCCESS");
            
            // Gửi email xác nhận đăng ký
            emailService.sendRegistrationConfirmation(email);
            
            // Thêm thông báo đăng ký thành công
            redirectAttributes.addFlashAttribute("registerSuccess", true);
            redirectAttributes.addFlashAttribute("registerMessage", "Đăng ký thành công! Vui lòng đăng nhập.");
            
            return "redirect:/login";
        }

        authService.logActivity(email, "REGISTER_FAILED - Email already exists");
        model.addAttribute("message", "Email đã tồn tại");
        return "register";
    }
}



