package com.example.method_security.service;

import com.example.method_security.model.Post;
import com.example.method_security.model.Status;
import com.example.method_security.model.User;
import com.example.method_security.repository.PostRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PostFilter;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@RequiredArgsConstructor
@Transactional
@Slf4j
public class PostService {
    private final PostRepository postRepository;

    /**
     * 1. 인증된 사용자만 게시글 작성 가능
     */
    @PreAuthorize("isAuthenticated()")
    public Post createPost(String title, String content, User author) {
        log.info("✏️ [PRE_AUTHORIZE] 게시글 작성 - 인증된 사용자");
        return postRepository.save(
                Post.builder()
                        .title(title)
                        .content(content)
                        .author(author)
                        .build()
        );
    }

    /**
     * 1-1. 인증된 사용자만 게시글 작성 가능 (공개/비공개 설정 포함)
     */
    @PreAuthorize("isAuthenticated()")
    public Post createPost(String title, String content, User author, boolean isPublic) {
        log.info("✏️ [PRE_AUTHORIZE] 게시글 작성 - 인증된 사용자 (공개설정: " + isPublic + ")");
        Post post = Post.builder()
                .title(title)
                .content(content)
                .author(author)
                .isPublic(isPublic)
                .status(isPublic ? Status.PUBLISHED : Status.DRAFT)
                .build();

        return postRepository.save(post);
    }

    /**
     * 2. 게시글 작성자나 관리자만 수정 가능
     */
    @PreAuthorize("#post.author.username == authentication.name or hasRole('ADMIN')")
    public Post updatePost(Post post) {
        log.info("✏️ [PRE_AUTHORIZE] 게시글 수정 - 작성자 또는 관리자");
        return postRepository.save(post);
    }

    /**
     * 3. 게시글 작성자나 관리자만 삭제 가능
     */
    @PreAuthorize("@postService.isPostOwner(#postId, authentication.name) or hasRole('ADMIN')")
    public void deletePost(Long postId) {
        log.info("🗑️ [PRE_AUTHORIZE] 게시글 삭제 - 커스텀 메서드 활용");
        postRepository.deleteById(postId);
    }

    /**
     * 4. 공개 게시글이거나 작성자 본인, 또는 관리자만 조회 가능
     */
    @PostAuthorize("returnObject == null or " +
            "returnObject.isPublic() == true or " +
            "returnObject.author.username == authentication.name or " +
            "hasRole('ADMIN')")
    public Post getPost(Long postId) {
        System.out.println("🔍 [POST_AUTHORIZE] 게시글 조회 - 공개글/작성자/관리자");
        return postRepository.findById(postId).orElse(null);
    }

    /**
     * 5. 모든 게시글 조회 후 권한 있는 것만 필터링
     */
    @PostFilter("filterObject.isPublic() == true or " +
            "filterObject.author.username == authentication.name or " +
            "hasRole('ADMIN')"
    )
    public List<Post> getAllPosts() {
        log.info("🔍 [POST_FILTER] 모든 게시글 조회 후 필터링");
        return postRepository.findAll();
    }

    /**
     * 6. 게시글 발행 - 작성자만 가능하고 DRAFT 상태만 발행 가능
     */
    @PreAuthorize("#post.author.username == authentication.name and #post.status.name() == 'DRAFT'")
    public Post publishPost(Post post) {
        log.info("📢 [PRE_AUTHORIZE] 게시글 발행 - 작성자이고 DRAFT 상태");
        post.setStatus(Status.PUBLISHED);
        post.setPublic(true);
        return postRepository.save(post);
    }

    /**
     * 7. 관리자만 모든 게시글 상태 변경 가능
     */
    @PreAuthorize("hasRole('ADMIN')")
    public void archivePosts(List<Long> postIds) {
        log.info("📦 [PRE_AUTHORIZE] 게시글 아카이브 - ADMIN 권한");
        List<Post> posts = postRepository.findAllById(postIds);
        posts.forEach(post -> post.setStatus(Status.ARCHIVED));
        postRepository.saveAll(posts);
    }

    /**
     * SpEL에서 사용할 헬퍼 메서드
     * 게시글 소유자인지 확인
     */
    public boolean isPostOwner(Long postId, String username) {
        Post post = postRepository.findById(postId).orElse(null);
        return post != null && post.getAuthor().getUsername().equals(username);
    }

    /**
     * 공개 게시글만 조회 (인증 불필요)
     */
    public List<Post> getPublicPosts() {
        log.info("🌍 공개 게시글 조회 - 인증 불필요");
        return postRepository.findByIsPublicTrue();
    }

    /**
     * 특정 사용자의 게시글 조회
     */
    public List<Post> getPostsByAuthor(User author) {
        log.info("👤 사용자별 게시글 조회 - " + author.getUsername());
        return postRepository.findByAuthor(author);
    }
}
