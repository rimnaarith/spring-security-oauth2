package com.naarith.oauth2.controller;


import com.naarith.oauth2.model.User;
import com.naarith.oauth2.model.UserPrincipal;
import com.naarith.oauth2.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import lombok.AllArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
@AllArgsConstructor
public class HomeController {

    private final AuthService authService;
    private final AuthenticationManager authenticationManager;
    @GetMapping({"", "/"})
    public String home(Model model,  @AuthenticationPrincipal Object principal, Authentication authentication) {
        User user = new User();
        if (principal instanceof OAuth2User oAuth2User && authentication instanceof OAuth2AuthenticationToken token) {
            user = authService.getUser(oAuth2User, token);
        } else if (principal instanceof UserPrincipal userPrincipal) {
            user = authService.getUser(userPrincipal.getUsername());
        }
        model.addAttribute("currentUser", user);
        model.addAttribute("users", authService.getUsers());
        return "index";
    }

    @GetMapping("/login")
    public String login(HttpSession session, Model model) {
        String error = (String) session.getAttribute("login_error");

        model.addAttribute("error", error);
        session.removeAttribute("login_error");
        return "login";
    }

    @GetMapping("/signup")
    public String signup(Model model) {
        model.addAttribute("dto", new RegisterDto(null, null, null));
        return "signup";
    }

    @PostMapping("/signup")
    public String submitForm(
            @Valid @ModelAttribute("dto") RegisterDto form,
            BindingResult bindingResult,   // ⚡ must be right after the @Valid param
            Model model,
            HttpServletRequest request
    ) {

        // Handle validation errors
        if (bindingResult.hasErrors()) {
            return "signup"; // redisplay form with validation messages
        }

        try {
            authService.signup(form);
        } catch (Exception e) {
            model.addAttribute("errorMessage", e.getMessage());
            return "signup";
        }


        // Authenticate manually
        UsernamePasswordAuthenticationToken authToken =
                new UsernamePasswordAuthenticationToken(form.username(), form.password());
        Authentication authentication = authenticationManager.authenticate(authToken);

        // Set into SecurityContext
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        // Save context to session (important!)
        HttpSession session = request.getSession(true);
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);


        return "redirect:/";
    }
}
