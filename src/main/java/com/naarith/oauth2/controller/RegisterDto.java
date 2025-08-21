package com.naarith.oauth2.controller;

import jakarta.validation.constraints.NotBlank;

public record RegisterDto(
        @NotBlank
        String name,
        @NotBlank
        String username,
        @NotBlank
        String password
) {}
