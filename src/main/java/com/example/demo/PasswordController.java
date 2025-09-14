package com.example.demo;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
public class PasswordController {

    // 🔹 Store saved app-passwords in memory
    private List<SavedPassword> savedPasswords = new ArrayList<>();

    // 🔹 Common unsafe passwords (blacklist)
    private static final List<String> COMMON_PASSWORDS = List.of(
            "123456", "password", "12345678", "qwerty", "abc123",
            "111111", "123123", "letmein", "welcome", "admin"
    );

    @GetMapping("/")
    public String home(Model model) {
        model.addAttribute("savedPasswords", savedPasswords);
        return "index";
    }

    // ✅ Check password strength (Ajax)
    @PostMapping("/check")
    @ResponseBody
    public String checkPassword(@RequestParam("password") String password) {
        return checkStrength(password);
    }

    // ✅ Random password generator (default 12)
    @GetMapping("/generate")
    @ResponseBody
    public String generatePassword() {
        return generateRandomPassword(12);
    }

    // ✅ Custom password generator
    @GetMapping("/generateCustom")
    @ResponseBody
    public String generateCustomPassword(@RequestParam int length,
                                         @RequestParam boolean upper,
                                         @RequestParam boolean lower,
                                         @RequestParam boolean digits,
                                         @RequestParam boolean special) {
        String chars = "";
        if (upper) chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        if (lower) chars += "abcdefghijklmnopqrstuvwxyz";
        if (digits) chars += "0123456789";
        if (special) chars += "!@#$%^&*()-+=<>?";

        if (chars.isEmpty()) {
            return "⚠ Please select at least one character type!";
        }

        SecureRandom random = new SecureRandom();
        StringBuilder password = new StringBuilder();

        for (int i = 0; i < length; i++) {
            password.append(chars.charAt(random.nextInt(chars.length())));
        }
        return password.toString();
    }

    // ✅ Save generated password for an app (no need to type again)
    @PostMapping("/savePassword")
    public String savePassword(@RequestParam String app,
                               @RequestParam String password,
                               Model model) {
        savedPasswords.add(new SavedPassword(app, password));
        model.addAttribute("savedPasswords", savedPasswords);
        return "index";
    }

    // 🔹 Password strength logic
    private String checkStrength(String password) {
        List<String> requirements = new ArrayList<>();
        int strengthPoints = 0;

        // 🚨 Blacklist check
        if (COMMON_PASSWORDS.contains(password.toLowerCase())) {
            return "❌ This password is too common and unsafe.";
        }

        if (password.length() >= 8) strengthPoints++;
        else requirements.add("At least 8 characters long");

        if (password.matches(".*[A-Z].*")) strengthPoints++;
        else requirements.add("At least one uppercase letter (A-Z)");

        if (password.matches(".*[a-z].*")) strengthPoints++;
        else requirements.add("At least one lowercase letter (a-z)");

        if (password.matches(".*[0-9].*")) strengthPoints++;
        else requirements.add("At least one digit (0-9)");

        if (password.matches(".*[!@#$%^&*()\\-+=<>?].*")) strengthPoints++;
        else requirements.add("At least one special character (!@#$%^&*()-+=<>?)");

        String strength;
        switch (strengthPoints) {
            case 5 -> strength = "Very Strong";
            case 4 -> strength = "Strong";
            case 3 -> strength = "Medium";
            case 2 -> strength = "Weak";
            default -> strength = "Very Weak";
        }

        StringBuilder result = new StringBuilder("Password Strength: " + strength + "<br/>");
        if (!requirements.isEmpty()) {
            for (String req : requirements) {
                result.append(" - ").append(req).append("<br/>");
            }
        } else {
            result.append("✅ All requirements met!");
        }
        return result.toString();
    }

    // 🔹 Helper for random passwords
    private String generateRandomPassword(int length) {
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-+=<>?";
        SecureRandom random = new SecureRandom();
        StringBuilder password = new StringBuilder();
        for (int i = 0; i < length; i++) {
            password.append(chars.charAt(random.nextInt(chars.length())));
        }
        return password.toString();
    }
}

// ✅ Helper class
class SavedPassword {
    private String app;
    private String password;

    public SavedPassword(String app, String password) {
        this.app = app;
        this.password = password;
    }

    public String getApp() {
        return app;
    }

    public String getPassword() {
        return password;
    }
}
