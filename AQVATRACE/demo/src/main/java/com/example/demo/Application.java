package com.example.demo;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

import jakarta.persistence.*;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * AquaTrace backend (Spring Boot + MySQL). Single file: bootstrap, JPA entities, repositories, REST API.
 * Sensor readings are SIMULATED. Production needs HTTPS, rate limiting, restricted CORS and DB migrations.
 */
@SpringBootApplication
@EnableJpaRepositories(considerNestedRepositories = true)
public class Application {

    public static void main(String[] args) {
        SpringApplication.run(Application.class, args);
    }

    @Bean
    WebMvcConfigurer cors() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry r) {
                // Open for local demo (index.html from file://). Restrict origins in production.
                r.addMapping("/api/**").allowedOriginPatterns("*").allowedMethods("*").allowedHeaders("*");
            }
        };
    }

    // ---------- entities ----------
    @Entity @Table(name = "users")
    public static class UserEntity {
        @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
        @Column(nullable = false) public String name;
        @Column(nullable = false, unique = true) public String email;
        @Column(nullable = false) public String organization;
        @Column(name = "password_hash", nullable = false) public String passwordHash;
        public UserEntity() {}
        UserEntity(String n, String e, String o, String h) { name = n; email = e; organization = o; passwordHash = h; }
    }

    @Entity @Table(name = "auth_tokens")
    public static class AuthToken {
        @Id @Column(length = 64) public String token;
        @Column(nullable = false) public String email;
        @Column(name = "created_at", nullable = false) public Instant createdAt = Instant.now();
        public AuthToken() {}
        AuthToken(String t, String e) { token = t; email = e; }
    }

    @Entity @Table(name = "segments")
    public static class Segment {
        @Id @Column(length = 16) public String id;
        public String status;
        public double pressure, pressureRef, flow, flowRef, acoustic;
        public Segment() {}
        Segment(String id, String st, double p, double pr, double f, double fr, double a) {
            this.id = id; status = st; pressure = p; pressureRef = pr; flow = f; flowRef = fr; acoustic = a;
        }
        public int getScore() {
            double s = Math.abs(pressure - pressureRef) / pressureRef * 60
                     + Math.abs(flow - flowRef) / flowRef * 50
                     + Math.max(0, acoustic - 30) * 0.45;
            return (int) Math.min(99, Math.round(s));
        }
    }

    @Entity @Table(name = "alerts")
    public static class Alert {
        @Id @GeneratedValue(strategy = GenerationType.IDENTITY) public Long id;
        @Column(name = "message", nullable = false) public String text;
        public String severity;
        @Column(name = "is_read") public boolean read;
        @Column(name = "created_at") public long timestamp = Instant.now().toEpochMilli();
        public Alert() {}
        Alert(String t, String s) { text = t; severity = s; }
    }

    // ---------- repositories ----------
    interface UserRepo extends JpaRepository<UserEntity, Long> { Optional<UserEntity> findByEmail(String email); }
    interface TokenRepo extends JpaRepository<AuthToken, String> {}
    interface SegmentRepo extends JpaRepository<Segment, String> { List<Segment> findAllByOrderByIdAsc(); }
    interface AlertRepo extends JpaRepository<Alert, Long> { List<Alert> findAllByOrderByTimestampDesc(); }

    record RegisterReq(String name, String email, String organization, String password) {}
    record LoginReq(String email, String password) {}

    // ---------- seed demo data on first run ----------
    @Bean
    CommandLineRunner seed(SegmentRepo segs, AlertRepo alerts) {
        return args -> {
            if (segs.count() == 0) {
                String[][] base = {{"P-01","ok"},{"P-02","warn"},{"P-03","ok"},{"P-04","leak"},{"P-05","ok"},
                                   {"P-06","ok"},{"P-07","warn"},{"P-08","ok"},{"P-09","ok"},{"P-10","ok"}};
                for (String[] b : base) {
                    segs.save(switch (b[1]) {
                        case "leak" -> new Segment(b[0], "leak", 3.1, 4.2, 15.6, 12, 72);
                        case "warn" -> new Segment(b[0], "warn", 3.8, 4.2, 13.4, 12, 48);
                        default -> new Segment(b[0], "ok", 4.2, 4.2, 12, 12, 22);
                    });
                }
            }
            if (alerts.count() == 0) {
                alerts.saveAll(List.of(new Alert("Suspected pressure anomaly on P-04", "danger"),
                        new Alert("Unusual flow variation on P-04", "danger"),
                        new Alert("Acoustic signal variation on P-07", "warn"),
                        new Alert("Sensor S-11 offline", "warn"),
                        new Alert("Analysis completed for network", "info")));
            }
        };
    }

    // ---------- API ----------
    @RestController
    @RequestMapping("/api")
    static class Api {
        private static final Pattern EMAIL = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}$");
        private static final Duration TOKEN_TTL = Duration.ofHours(24);
        private final BCryptPasswordEncoder enc = new BCryptPasswordEncoder();
        private final Random rnd = new Random();
        private final UserRepo users; private final TokenRepo tokens; private final SegmentRepo segs; private final AlertRepo alerts;

        Api(UserRepo u, TokenRepo t, SegmentRepo s, AlertRepo a) { users = u; tokens = t; segs = s; alerts = a; }

        private ResponseStatusException bad(String m) { return new ResponseStatusException(HttpStatus.BAD_REQUEST, m); }
        private static boolean blank(String s) { return s == null || s.isBlank(); }

        private UserEntity auth(String h) {
            if (h == null || !h.startsWith("Bearer ")) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Missing token");
            AuthToken t = tokens.findById(h.substring(7)).orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid token"));
            if (t.createdAt.plus(TOKEN_TTL).isBefore(Instant.now())) {
                tokens.delete(t);
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token expired");
            }
            return users.findByEmail(t.email).orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unknown user"));
        }

        private Map<String, Object> session(UserEntity u) {
            String t = UUID.randomUUID().toString();
            tokens.save(new AuthToken(t, u.email));
            return Map.of("token", t, "user", Map.of("name", u.name, "email", u.email, "organization", u.organization));
        }

        @GetMapping("/health")
        public Map<String, Object> health() {
            return Map.of("status", "UP", "database", "MySQL", "segments", segs.count(), "data", "SIMULATED");
        }

        // ----- auth -----
        @PostMapping("/auth/register")
        public ResponseEntity<Map<String, Object>> register(@RequestBody RegisterReq r) {
            if (blank(r.name()) || blank(r.email()) || blank(r.organization()) || blank(r.password())) throw bad("Fill in every field.");
            String email = r.email().trim().toLowerCase();
            if (!EMAIL.matcher(email).matches()) throw bad("Enter a valid email address.");
            if (r.password().length() < 8 || !r.password().matches(".*\\d.*") || !r.password().matches(".*[A-Za-z].*"))
                throw bad("Password needs 8+ characters with letters and numbers.");
            if (users.findByEmail(email).isPresent()) throw new ResponseStatusException(HttpStatus.CONFLICT, "Email already registered.");
            UserEntity u = users.save(new UserEntity(r.name().trim(), email, r.organization().trim(), enc.encode(r.password())));
            return ResponseEntity.status(HttpStatus.CREATED).body(session(u));
        }

        @PostMapping("/auth/login")
        public Map<String, Object> login(@RequestBody LoginReq r) {
            if (blank(r.email()) || blank(r.password())) throw bad("Enter your email and password.");
            UserEntity u = users.findByEmail(r.email().trim().toLowerCase()).orElse(null);
            if (u == null || !enc.matches(r.password(), u.passwordHash))
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Incorrect email or password.");
            return session(u);
        }

        @PostMapping("/auth/demo")
        public Map<String, Object> demo() {
            UserEntity u = users.findByEmail("demo@aquatrace.example").orElseGet(() ->
                    users.save(new UserEntity("Demo User", "demo@aquatrace.example", "AquaTrace Demo Org", enc.encode(UUID.randomUUID().toString()))));
            return session(u);
        }

        @GetMapping("/auth/me")
        public Map<String, String> me(@RequestHeader(value = "Authorization", required = false) String h) {
            UserEntity u = auth(h);
            return Map.of("name", u.name, "email", u.email, "organization", u.organization);
        }

        @PostMapping("/auth/logout")
        public Map<String, String> logout(@RequestHeader(value = "Authorization", required = false) String h) {
            auth(h);
            tokens.deleteById(h.substring(7));
            return Map.of("status", "logged out");
        }

        // ----- segments -----
        @Transactional
        @GetMapping("/segments")
        public Map<String, Object> segments(@RequestHeader(value = "Authorization", required = false) String h,
                                            @RequestParam(required = false) String status) {
            auth(h);
            List<Segment> all = segs.findAllByOrderByIdAsc();
            for (Segment s : all) { // simulated sensor drift, persisted
                s.pressure += (rnd.nextDouble() - .5) * .06;
                s.flow += (rnd.nextDouble() - .5) * .2;
                s.acoustic = Math.max(10, s.acoustic + (rnd.nextDouble() - .5) * 3);
            }
            segs.saveAll(all);
            return Map.of("dataType", "SIMULATED",
                    "segments", all.stream().filter(s -> status == null || s.status.equals(status)).toList());
        }

        @GetMapping("/segments/{id}")
        public Segment segment(@RequestHeader(value = "Authorization", required = false) String h, @PathVariable String id) {
            auth(h);
            return segs.findById(id.toUpperCase()).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Segment not found"));
        }

        // ----- analysis (illustrative rules, NOT a trained ML model) -----
        @PostMapping("/analysis/run")
        public Map<String, Object> analyse(@RequestHeader(value = "Authorization", required = false) String h) {
            auth(h);
            List<Segment> ranked = segs.findAll().stream().sorted(Comparator.comparingInt(Segment::getScore).reversed()).toList();
            Segment top = ranked.get(0);
            alerts.save(new Alert("Analysis completed: anomaly in " + top.id, "info"));
            return Map.of(
                "disclaimer", "Illustrative rule-based scoring on simulated data. Not a trained model; confidence is not validated accuracy.",
                "suspectedSegment", top.id,
                "illustrativeConfidence", Math.min(96, 60 + top.getScore() / 3),
                "estimatedOffsetMeters", 40 + rnd.nextInt(120),
                "ranking", ranked.stream().limit(5).map(s -> Map.of("segment", s.id, "score", s.getScore())).toList(),
                "reasons", List.of("Pressure below healthy reference", "Flow above reference", "Elevated acoustic level", "Multiple signals agree"));
        }

        // ----- alerts -----
        @GetMapping("/alerts")
        public List<Alert> alerts(@RequestHeader(value = "Authorization", required = false) String h,
                                  @RequestParam(required = false) String severity) {
            auth(h);
            return alerts.findAllByOrderByTimestampDesc().stream().filter(a -> severity == null || a.severity.equals(severity)).toList();
        }

        @PostMapping("/alerts/{id}/read")
        public Map<String, String> read(@RequestHeader(value = "Authorization", required = false) String h, @PathVariable long id) {
            auth(h);
            Alert a = alerts.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Alert not found"));
            a.read = true;
            alerts.save(a);
            return Map.of("status", "read");
        }

        @DeleteMapping("/alerts")
        public Map<String, String> clear(@RequestHeader(value = "Authorization", required = false) String h) {
            auth(h);
            alerts.deleteAll();
            return Map.of("status", "cleared");
        }

        // ----- report -----
        @GetMapping(value = "/reports/csv", produces = "text/csv")
        public ResponseEntity<String> csv(@RequestHeader(value = "Authorization", required = false) String h,
                                          @RequestParam(required = false) String segment) {
            auth(h);
            StringBuilder sb = new StringBuilder("Segment,Pressure_bar,Flow_Ls,Acoustic_idx,Score,Status,Data\n");
            for (Segment s : segs.findAllByOrderByIdAsc()) {
                if (segment != null && !s.id.equalsIgnoreCase(segment)) continue;
                sb.append(String.format(Locale.ROOT, "%s,%.1f,%.1f,%d,%d,%s,SIMULATED%n",
                        s.id, s.pressure, s.flow, Math.round(s.acoustic), s.getScore(), s.status));
            }
            return ResponseEntity.ok().header("Content-Disposition", "attachment; filename=aquatrace-report.csv")
                    .contentType(MediaType.parseMediaType("text/csv")).body(sb.toString());
        }
    }
}