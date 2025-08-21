package com.naarith.oauth2.config;

import com.naarith.oauth2.service.AuthService;
import lombok.AllArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
@AllArgsConstructor
public class SecurityConfig {


    private final AuthService authService;
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/signup", "/css/**", "/js/**").permitAll()
                        .anyRequest().authenticated())
                .oauth2Login(oauth2 -> oauth2
                        .loginPage("/login")
                        .successHandler((request, response, authentication) -> {
                            // custom logic after OAuth2 login
                            OAuth2AuthenticationToken token = (OAuth2AuthenticationToken) authentication;
                            authService.addOauthUserIfNotExist(token);

                            // Create user in DB if not exists
                            // Redirect or return custom response
                            response.sendRedirect("/");
                        })
                        .permitAll()
                )
                .formLogin(form -> form
                        .loginPage("/login")
                        .failureHandler((request, response, exception) -> {

                            var session = request.getSession();
                            String errorType;

                            if (exception instanceof UsernameNotFoundException) {
                                errorType = "user_not_found";
                            } else if (exception instanceof BadCredentialsException) {
                                errorType = "invalid_password";
                            } else {
                                errorType = "other_error";
                            }
                            session.setAttribute("login_error", errorType);
                            response.sendRedirect("/login");
                        })
                        .successHandler(((request, response, authentication) -> {
                            response.sendRedirect("/");
                        }))
                        .permitAll()
                )
                .httpBasic(AbstractHttpConfigurer::disable);;

        return http.build();
    }


}
