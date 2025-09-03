package com.example.method_security.service;

import com.example.method_security.model.Department;
import com.example.method_security.model.Role;
import com.example.method_security.model.User;
import com.example.method_security.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@RequiredArgsConstructor
@Transactional
@Slf4j
public class UserService {
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * 1. @Secured를 사용한 단순 역할 기반 제어
     * 관리자만 모든 사용자 목록 조회 가능
     */
    @Secured("ROLE_ADMIN")
    public List<User> getAllUsers() {
        log.info("🔍 [SECURED] 모든 사용자 조회 - ADMIN 권한 필요");
        return userRepository.findAll();
    }

    /**
     * 2. @PreAuthorize를 사용한 복합 조건 제어
     * 관리자이거나 동일 부서 매니저만 사용자 생성 가능
     */
    @PreAuthorize("hasRole('ADMIN') or (hasRole('MANAGER') and #user.department == authentication.principal.department)")
    public User createUser(User user){
        log.info("✏️ [PRE_AUTHORIZE] 사용자 생성 - 관리자 또는 동일 부서 매니저");
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        return userRepository.save(user);
    }

    /**
     * 3. @PreAuthorize를 사용한 파라미터 기반 제어
     * 본인 정보이거나 관리자만 사용자 정보 수정 가능
     */
    @PreAuthorize("hasRole('ADMIN') or #userId == authentication.principal.id")
    public User updateUser(Long userId, User updatedUser) {
        log.info("✏️ [PRE_AUTHORIZE] 사용자 정보 수정 - 본인 또는 관리자");
        User existingUser = userRepository.findById(userId)
                .orElseThrow(() -> new RuntimeException("사용자를 찾을 수 없습니다."));
        existingUser.setEmail(updatedUser.getEmail());
        return userRepository.save(existingUser);
    }

    /**
     * 4. @PostAuthorize를 사용한 리턴 값 기반 제어
     * 사용자 조회 후 본인 정보이거나 같은 부서, 또는 관리자인 경우만 반환
     */
    @PostAuthorize("returnObject == null or " +
            "returnObject.id == authentication.principal.id or " +
            "returnObject.department == authentication.principal.department or " +
            "hasRole('ADMIN')"
    )
    public User getUserById(Long userId){
        log.info("🔍 [POST_AUTHORIZE] 사용자 조회 - 리턴 후 권한 검증");
        return userRepository.findById(userId).orElse(null);
    }

    /**
     * 5. 관리자만 사용자 삭제 가능
     */
    @PreAuthorize("hasRole('ADMIN')")
    public void deleteUser(Long userId){
        log.info("🗑️ [PRE_AUTHORIZE] 사용자 삭제 - ADMIN 권한 필요");
        userRepository.deleteById(userId);
    }

    /**
     * 6. 복잡한 SpEL 표현식 활용
     * 매니저는 자신의 부서원만, 관리자는 모든 사용자 비활성화 가능
     */
    @PreAuthorize("hasRole('ADMIN') or " +
            "(hasRole('MANAGER') and @userService.isSameDepartment(#userId, authentication))"
    )
    public void deactivateUser (Long userId) {
        log.info("⏸️ [PRE_AUTHORIZE] 사용자 비활성화 - 부서 확인");
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new RuntimeException("사용자를 찾을 수 없습니다."));
        user.setEnabled(false);
        userRepository.save(user);
    }

    /**
     * SpEL에서 사용할 헬퍼 메서드
     * 사용자가 같은 부서에 속하는지 확인
     */
    public boolean isSameDepartment(Long userId, Authentication authentication) {
        User currentUser = (User) authentication.getPrincipal();
        User targetUser = userRepository.findById(userId).orElse(null);

        return targetUser != null && currentUser.getDepartment() == targetUser.getDepartment();
    }

    // 인증 없이 접근 가능한 메서드(사용자 등록)
    public User registerUser(String username, String password, String email, Role role, Department department) {
        log.info("📝 사용자 등록 - 인증 불필요");

        if (userRepository.existsByUsername(username)) {
            throw new RuntimeException("이미 존재하는 사용자명입니다.");
        }

        User user = User.builder()
                .username(username)
                .password(passwordEncoder.encode(password))
                .email(email)
                .role(role)
                .department(department)
                .enabled(true)
                .build();

        return userRepository.save(user);
    }

    @Transactional(readOnly = true)
    public Optional<User> findByUserName(String username) {
        return userRepository.findByUsername(username);
    }
}
