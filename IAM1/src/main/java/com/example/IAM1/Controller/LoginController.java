package com.example.IAM1.Controller;

import com.example.IAM1.entity.User;
import com.example.IAM1.service.AuthService;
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

    public LoginController(AuthService authService) {
        this.authService = authService;
    }

    @GetMapping("/login")
    public String showLoginForm(HttpSession session, Model model) {
        Object logoutSuccess = session.getAttribute("logoutSuccess");
        if (logoutSuccess != null) {
            model.addAttribute("logoutSuccess", true);
            session.removeAttribute("logoutSuccess");
        }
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
            authService.logActivity(email, "LOGIN_FAILED");
            redirectAttributes.addFlashAttribute("error", "Email hoặc mật khẩu không đúng");
            return "redirect:/login";
        }
        authService.logActivity(user.getEmail(), "LOGIN_SUCCESS");

        session.setAttribute("loggedInUser", user);
        redirectAttributes.addFlashAttribute("loginSuccess", true);

        return "redirect:/profile";
    }
}

