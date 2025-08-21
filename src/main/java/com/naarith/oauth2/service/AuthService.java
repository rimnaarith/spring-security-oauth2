package com.naarith.oauth2.service;

import com.naarith.oauth2.controller.RegisterDto;
import com.naarith.oauth2.model.User;
import com.naarith.oauth2.repo.UserRepo;
import lombok.AllArgsConstructor;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@AllArgsConstructor
@Service
public class AuthService {

    private final UserRepo userRepo;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public void signup(RegisterDto dto) {

        final var u = userRepo.findByUsername(dto.username());
        if (u.isPresent()) throw new RuntimeException("Username is already in use.");

        final var user = User.builder()
                .name(dto.name())
                .username(dto.username())
                .password(passwordEncoder.encode(dto.password()))
                .provider("local")
                .build();
        userRepo.save(user);
    }

    @Transactional
    public void addOauthUserIfNotExist(OAuth2AuthenticationToken token) {
        final String providerId;
        final String name;
        final String email;
        final String provider = token.getAuthorizedClientRegistrationId();
        if ("github".equals(provider)) {
            providerId = token.getPrincipal().getAttribute("id").toString();
            email = token.getPrincipal().getAttribute("email");
            name = token.getPrincipal().getAttribute("name");
        } else if ("google".equals(provider)) {
            providerId = token.getPrincipal().getAttribute("sub");
            email = token.getPrincipal().getAttribute("email");
            name = token.getPrincipal().getAttribute("name");
        } else {
            throw new IllegalArgumentException("Unsupported provider: " + provider);
        }

        final var user = userRepo.findByProviderAndProviderId(provider, providerId);
        if (user.isEmpty()) {
            userRepo.save(User.builder()
                            .provider(provider)
                            .providerId(providerId)
                            .name(name)
                            .email(email)
                    .build());
        }
    }

    public List<User> getUsers() {
        return userRepo.findAll();
    }

    public User getUser(OAuth2User auth2User, OAuth2AuthenticationToken token) {
        final String provider = token.getAuthorizedClientRegistrationId();
        final String providerId;
        if ("github".equals(provider)) {
            providerId = auth2User.getAttribute("id").toString();
        } else if ("google".equals(provider)) {
            providerId = auth2User.getAttribute("sub");
        } else {
            throw new IllegalArgumentException("Unsupported provider: " + provider);
        }

        return userRepo.findByProviderAndProviderId(provider, providerId)
                .orElseThrow(() -> new UsernameNotFoundException("User not found!"));
    }
    public User getUser(String username) {
        return userRepo.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found!"));
    }
}
