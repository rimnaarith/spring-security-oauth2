package com.naarith.oauth2.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/demo")
public class DemoController {
    @GetMapping
    public ResponseEntity<String> hello(@AuthenticationPrincipal Object principal) {
        String name;

        if (principal instanceof OAuth2User oauth2User) {
            name = oauth2User.getAttribute("name");
        } else if (principal instanceof UserDetails userDetails) {
            name = userDetails.getUsername();
        } else {
            name = principal.toString();
        }
        return ResponseEntity.ok("Hello world!!!!!!!!!!" + name);
    }
}
