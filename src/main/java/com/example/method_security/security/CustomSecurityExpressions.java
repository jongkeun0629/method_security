package com.example.method_security.security;

import com.example.method_security.model.Department;
import com.example.method_security.model.Role;
import com.example.method_security.model.User;
import com.example.method_security.repository.PostRepository;
import com.example.method_security.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import java.time.LocalTime;

@Component("customSecurity")
@RequiredArgsConstructor
@Slf4j
public class CustomSecurityExpressions {
    private final UserRepository userRepository;
    private final PostRepository postRepository;

    //  업무시간 9 ~ 17
    public boolean isBusinessHours() {
        LocalTime now = LocalTime.now();
        LocalTime start = LocalTime.of(9, 0);
        LocalTime end = LocalTime.of(17, 0);

        boolean result = now.isAfter(start) && now.isBefore(end);
        log.info("🕐 업무 시간 체크: " + now + " -> " + result);
        return result;
    }

    // authentication.getPrincipal() instanceof  User user
    // 타입이 User 인지 확인. 참이면 user로 로직 수행, 거짓은 false

    // user 활성화 여부 체크
    public boolean isActiveUser(Authentication authentication) {
        if (authentication.getPrincipal() instanceof User user) {
            return user.isEnabled() && user.isAccountNonExpired();
        }
        return false;
    }

    // user 특정 부서에 속해 있는지
    public boolean isDepartmentMember(Department department, Authentication authentication) {
        if (authentication.getPrincipal() instanceof  User user) {
            return user.getDepartment() == department;
        }
        return false;
    }

    // 매니저 or 관리자
    public boolean isManagerOrHigher(Authentication authentication) {
        if (authentication.getPrincipal() instanceof User user) {
            return user.getRole() == Role.MANAGER || user.getRole() == Role.ADMIN;
        }
        return false;
    }

    // 게시물 개수 측정(인자값과 비교하여 boolean값 반환. 없으면 false)
    public boolean hasMinimumPosts(int minimumCount, Authentication authentication) {
        if (authentication.getPrincipal() instanceof  User user) {
            int postCount = postRepository.findByAuthor(user).size();
            return postCount >= minimumCount;
        }
        return false;
    }
}