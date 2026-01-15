package com.example.IAM1.Controller;

import com.example.IAM1.entity.User;
import com.example.IAM1.service.AuthService;
import com.example.IAM1.service.TwoFactorService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;


@Controller
public class LoginController {
    private final AuthService authService;
    private final TwoFactorService twoFactorService;

    public LoginController(AuthService authService, TwoFactorService twoFactorService) {
        this.authService = authService;
        this.twoFactorService = twoFactorService;
    }

    @GetMapping("/login")
    public String showLoginForm(Model model) {
        // Flash attribute từ redirect sẽ tự động được thêm vào model
        // Không cần đọc từ session nữa
        return "login";
    }

    @PostMapping("/login")
    public String login(
            @RequestParam String email,
            @RequestParam String password,
            HttpSession session,
            RedirectAttributes redirectAttributes
    ) {
        User user = authService.login(email, password);

        if (user == null) {
            System.out.println("[LoginController] Login FAILED - Invalid credentials");
            authService.logActivity(email, "LOGIN_FAILED");
            redirectAttributes.addFlashAttribute("error", "Email hoặc mật khẩu không đúng");
            return "redirect:/login";
        }
        
        System.out.println("[LoginController] Login SUCCESS - User found: " + user.getEmail());
        String otpCode = twoFactorService.generateAndSendOTP(user.getEmail());
        
        if (otpCode == null) {
            redirectAttributes.addFlashAttribute("error", "Không thể gửi mã OTP. Vui lòng thử lại sau.");
            return "redirect:/login";
        }
    
        session.setAttribute("pendingLoginEmail", user.getEmail());
        session.setAttribute("pendingLoginUser", user);
        
       
        
        redirectAttributes.addFlashAttribute("message", "Mã OTP đã được gửi đến email của bạn. Vui lòng kiểm tra và nhập mã.");
        return "redirect:/verify-otp";
    }
    
    @GetMapping("/verify-otp")
    public String showOTPVerificationForm(HttpSession session, Model model) {
        String pendingEmail = (String) session.getAttribute("pendingLoginEmail");
        if (pendingEmail == null) {
            return "redirect:/login";
        }
        
        model.addAttribute("email", pendingEmail);
        return "verify-otp";
    }
    
    @PostMapping("/verify-otp")
    public String verifyOTP(
            @RequestParam String otpCode,
            HttpSession session,
            HttpServletResponse response,
            RedirectAttributes redirectAttributes
    ) {
        String pendingEmail = (String) session.getAttribute("pendingLoginEmail");
        User pendingUser = (User) session.getAttribute("pendingLoginUser");
        
        if (pendingEmail == null || pendingUser == null) {
            redirectAttributes.addFlashAttribute("error", "Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.");
            return "redirect:/login";
        }
        boolean isValid = twoFactorService.verifyOTP(pendingEmail, otpCode);
        
        if (!isValid) {
            
            redirectAttributes.addFlashAttribute("error", "Mã OTP không đúng hoặc đã hết hạn. Vui lòng thử lại.");
            redirectAttributes.addFlashAttribute("email", pendingEmail);
            return "redirect:/verify-otp";
        }
        
        System.out.println("[LoginController] OTP verified - Completing login");

        String accessToken = authService.generateAccessToken(pendingUser.getEmail());
        String refreshToken = authService.generateRefreshToken(pendingUser.getEmail());

        System.out.println("========================================");
        System.out.println("[LoginController] ✅ LOGIN SUCCESSFUL (2FA)");
        System.out.println("[LoginController] Email: " + pendingUser.getEmail());
        System.out.println("[LoginController] Access Token: " + accessToken);
        System.out.println("[LoginController] Refresh Token: " + refreshToken);
        System.out.println("========================================");
        
        authService.logActivity(pendingUser.getEmail(), "Đăng nhập thành công (2FA)");
        session.removeAttribute("pendingLoginEmail");
        session.removeAttribute("pendingLoginUser");
        session.setAttribute("loggedInUser", pendingUser);
        session.setAttribute("accessToken", accessToken);
        session.setAttribute("refreshToken", refreshToken);
        
        
        Cookie authCookie = new Cookie("AUTH_TOKEN", accessToken);
        authCookie.setHttpOnly(true);
        authCookie.setSecure(false); 
        authCookie.setPath("/");
        authCookie.setMaxAge(15 * 60); 
        response.addCookie(authCookie);
        
        redirectAttributes.addFlashAttribute("loginSuccess", true);
        return "redirect:/profile";
    }
    
    @PostMapping("/resend-otp")
    public String resendOTP(HttpSession session, RedirectAttributes redirectAttributes) {
        String pendingEmail = (String) session.getAttribute("pendingLoginEmail");
        
        if (pendingEmail == null) {
            redirectAttributes.addFlashAttribute("error", "Phiên đăng nhập đã hết hạn.");
            return "redirect:/login";
        }
        
        String otpCode = twoFactorService.generateAndSendOTP(pendingEmail);
        
        if (otpCode == null) {
            redirectAttributes.addFlashAttribute("error", "Không thể gửi lại mã OTP. Vui lòng thử lại sau.");
        } else {
            redirectAttributes.addFlashAttribute("message", "Mã OTP mới đã được gửi đến email của bạn.");
        }
        
        return "redirect:/verify-otp";
    }
}

