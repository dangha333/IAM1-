package com.example.IAM1.Controller;

import com.example.IAM1.service.AuthService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

@Controller
public class RegisterController {

    private final AuthService authService;

    public RegisterController(AuthService authService) {
        this.authService = authService;
    }

    @GetMapping("/register")
    public String showRegisterForm() {
        return "register";
    }

    @PostMapping("/register")
    public String register(
            @RequestParam String email,
            @RequestParam String password,
            Model model
    ) {
        boolean success = authService.register(email, password);

        if (success) {
            return "redirect:/login";
        }

        model.addAttribute("message", "Email đã tồn tại");
        return "register";
    }
}





