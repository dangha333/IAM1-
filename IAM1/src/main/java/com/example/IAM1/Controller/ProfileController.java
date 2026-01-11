package com.example.IAM1.Controller;

import com.example.IAM1.entity.User;
import com.example.IAM1.respository.UserRepository;
import com.example.IAM1.service.AuthService;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

@Controller
public class ProfileController {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private AuthService authService;

    @GetMapping("/profile")
    public String showProfile(HttpSession session, Model model) {
        Object userObj = session.getAttribute("loggedInUser");

        if (userObj == null) {
            return "redirect:/login";
        }

        User user = (User) userObj;

        model.addAttribute("name", user.getName());
        model.addAttribute("email", user.getEmail());
        model.addAttribute("phone", user.getPhone());
        model.addAttribute("address", user.getAddress());
        model.addAttribute("birthdate", user.getBirthdate());
        model.addAttribute("avatar", user.getAvatar());

        // add recent activities to the model
        List<String> activities = authService.getUserActivities(user.getEmail());
        model.addAttribute("activities", activities);

        Object loginSuccess = session.getAttribute("loginSuccess");

        if (loginSuccess != null) {
            model.addAttribute("loginSuccess", true);
            session.removeAttribute("loginSuccess");
        }

        return "profile";   
    }

    @RequestMapping("/logout")
    @PostMapping
    public String logout(HttpSession session, RedirectAttributes redirectAttributes) {
        Object userObj = session.getAttribute("loggedInUser");
        if (userObj instanceof User) {
            // record logout before invalidating session
            authService.logActivity(((User) userObj).getEmail(), "LOGOUT");
        }
        redirectAttributes.addFlashAttribute("logoutSuccess", true);
        session.invalidate();
        return "redirect:/login";
    }

    @GetMapping("/edit-profile")
    public String showEditProfile(HttpSession session, Model model) {
        Object userObj = session.getAttribute("loggedInUser");

        if (userObj == null) {
            return "redirect:/login";
        }

        User user = (User) userObj;
        model.addAttribute("user", user);

        return "edit-profile";
    }

    @PostMapping("/update-profile")
    public String updateProfile(HttpSession session, 
                               @RequestParam(required = false) String name,
                               @RequestParam(required = false) String email,
                               @RequestParam(required = false) String phone,
                               @RequestParam(required = false) String address,
                               @RequestParam(required = false) String birthdate,
                               Model model,
                               RedirectAttributes redirectAttributes) {
        Object userObj = session.getAttribute("loggedInUser");

        if (userObj == null) {
            return "redirect:/login";
        }

        User user = (User) userObj;

        // Validation
        if (name == null || name.trim().isEmpty()) {
            model.addAttribute("error", "Tên không được để trống");
            model.addAttribute("user", user);
            model.addAttribute("formName", name);
            model.addAttribute("formEmail", email);
            model.addAttribute("formPhone", phone);
            model.addAttribute("formAddress", address);
            model.addAttribute("formBirthdate", birthdate);
            return "edit-profile";
        }

        if (email == null || email.trim().isEmpty() || !email.contains("@")) {
            model.addAttribute("error", "Email không hợp lệ");
            model.addAttribute("user", user);
            model.addAttribute("formName", name);
            model.addAttribute("formEmail", email);
            model.addAttribute("formPhone", phone);
            model.addAttribute("formAddress", address);
            model.addAttribute("formBirthdate", birthdate);
            return "edit-profile";
        }

        if (phone == null || phone.trim().isEmpty() || !phone.matches("\\d{10,11}")) {
            model.addAttribute("error", "Số điện thoại phải có 10-11 chữ số");
            model.addAttribute("user", user);
            model.addAttribute("formName", name);
            model.addAttribute("formEmail", email);
            model.addAttribute("formPhone", phone);
            model.addAttribute("formAddress", address);
            model.addAttribute("formBirthdate", birthdate);
            return "edit-profile";
        }

        if (address == null || address.trim().isEmpty()) {
            model.addAttribute("error", "Địa chỉ không được để trống");
            model.addAttribute("user", user);
            model.addAttribute("formName", name);
            model.addAttribute("formEmail", email);
            model.addAttribute("formPhone", phone);
            model.addAttribute("formAddress", address);
            model.addAttribute("formBirthdate", birthdate);
            return "edit-profile";
        }

        // Update user
        user.setName(name.trim());
        user.setEmail(email.trim());
        user.setPhone(phone.trim());
        user.setAddress(address.trim());
        user.setBirthdate(birthdate);

        // Save to database
        userRepository.save(user);

        session.setAttribute("loggedInUser", user);
        redirectAttributes.addFlashAttribute("updateSuccess", true);

        return "redirect:/profile";
    }

    @GetMapping("/change-password")
    public String showChangePassword(HttpSession session, Model model) {
        Object userObj = session.getAttribute("loggedInUser");
        if (userObj == null) {
            return "redirect:/login";
        }
        return "change-password";
    }

    @PostMapping("/change-password")
    public String changePassword(HttpSession session,
                                 @RequestParam(required = false) String oldPassword,
                                 @RequestParam(required = false) String newPassword,
                                 @RequestParam(required = false) String confirmPassword,
                                 Model model,
                                 RedirectAttributes redirectAttributes) {
        Object userObj = session.getAttribute("loggedInUser");
        if (userObj == null) {
            return "redirect:/login";
        }

        User user = (User) userObj;

        // Basic validation
        if (oldPassword == null || oldPassword.trim().isEmpty()) {
            model.addAttribute("changeError", "Vui lòng nhập mật khẩu cũ");
            return "change-password";
        }
        if (newPassword == null || newPassword.trim().isEmpty()) {
            model.addAttribute("changeError", "Vui lòng nhập mật khẩu mới");
            return "change-password";
        }
        if (!newPassword.equals(confirmPassword)) {
            model.addAttribute("changeError", "Mật khẩu mới và xác nhận không khớp");
            return "change-password";
        }
        if (newPassword.length() < 6) {
            model.addAttribute("changeError", "Mật khẩu mới phải có ít nhất 6 ký tự");
            return "change-password";
        }

        boolean ok = authService.changePassword(user, oldPassword, newPassword);
        if (!ok) {
            model.addAttribute("changeError", "Mật khẩu cũ không đúng");
            return "change-password";
        }

        session.setAttribute("loggedInUser", userRepository.findByEmail(user.getEmail()).orElse(user));
        redirectAttributes.addFlashAttribute("changeSuccess", true);
        return "redirect:/profile";
    }

    @GetMapping("/forgot-password")
    public String showForgotPassword() {
        return "forgot-password";
    }

    @PostMapping("/forgot-password")
    public String handleForgotPassword(@RequestParam(required = false) String email,
                                       Model model,
                                       RedirectAttributes redirectAttributes) {
        if (email == null || email.trim().isEmpty()) {
            model.addAttribute("fpError", "Vui lòng nhập email");
            return "forgot-password";
        }

        var userOpt = userRepository.findByEmail(email.trim());
        if (userOpt.isEmpty()) {
            model.addAttribute("fpError", "Email không tồn tại");
            return "forgot-password";
        }

        authService.createPasswordResetCode(email.trim());
        // chuyển hướng đến trang reset-password với email đã được mã hóa trên query param
        String encodedEmail = URLEncoder.encode(email.trim(), StandardCharsets.UTF_8);
        return "redirect:/reset-password?email=" + encodedEmail;
    }

    @GetMapping("/reset-password")
    public String showResetPassword(@RequestParam(required = false) String email, Model model) {
        model.addAttribute("email", email);
        return "reset-password";
    }

    @PostMapping("/reset-password")
    public String handleResetPassword(@RequestParam String email,
                                      @RequestParam String code,
                                      @RequestParam String newPassword,
                                      @RequestParam String confirmPassword,
                                      Model model,
                                      RedirectAttributes redirectAttributes) {
        if (email == null || email.trim().isEmpty()) {
            model.addAttribute("rpError", "Email không hợp lệ");
            return "reset-password";
        }
        if (code == null || code.trim().isEmpty()) {
            model.addAttribute("rpError", "Vui lòng nhập mã xác nhận");
            model.addAttribute("email", email);
            return "reset-password";
        }
        if (newPassword == null || newPassword.length() < 6) {
            model.addAttribute("rpError", "Mật khẩu mới phải có ít nhất 6 ký tự");
            model.addAttribute("email", email);
            return "reset-password";
        }
        if (!newPassword.equals(confirmPassword)) {
            model.addAttribute("rpError", "Mật khẩu xác nhận không khớp");
            model.addAttribute("email", email);
            return "reset-password";
        }

        boolean ok = authService.resetPasswordWithCode(email.trim(), code.trim(), newPassword);
        if (!ok) {
            model.addAttribute("rpError", "Mã xác nhận không hợp lệ hoặc đã hết hạn");
            model.addAttribute("email", email);
            return "reset-password";
        }

        redirectAttributes.addFlashAttribute("resetSuccess", true);
        return "redirect:/login";
    }
}
