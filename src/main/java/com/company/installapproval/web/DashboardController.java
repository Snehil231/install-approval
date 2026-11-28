package com.company.installapproval.web;

import com.company.installapproval.domain.Enums.Decision;
import com.company.installapproval.domain.Enums.Source;
import com.company.installapproval.domain.InstallRequest;
import com.company.installapproval.policy.PolicyService;
import com.company.installapproval.service.RequestService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.List;
import java.util.Map;

@Controller
public class DashboardController {

    private final RequestService service;
    private final PolicyService policy;

    public DashboardController(RequestService service, PolicyService policy) {
        this.service = service;
        this.policy = policy;
    }

    /** Form input. All of it is untrusted: validated for shape here, judged by the engine. */
    public static class RequestForm {
        @NotBlank public String requester;
        @NotBlank @Size(max = 100) public String software;
        @NotNull public Source source;
        @Size(max = 300) public String sourceUrl;
        @Size(max = 30) public String version = "latest";
        @Size(max = 1000) public String justification;

        public String getRequester() { return requester; }
        public void setRequester(String v) { requester = v; }
        public String getSoftware() { return software; }
        public void setSoftware(String v) { software = v; }
        public Source getSource() { return source; }
        public void setSource(Source v) { source = v; }
        public String getSourceUrl() { return sourceUrl; }
        public void setSourceUrl(String v) { sourceUrl = v; }
        public String getVersion() { return version; }
        public void setVersion(String v) { version = v; }
        public String getJustification() { return justification; }
        public void setJustification(String v) { justification = v; }
    }

    @GetMapping("/")
    public String dashboard(Model model) {
        model.addAttribute("requests", service.all());
        model.addAttribute("approved", service.count(Decision.APPROVED));
        model.addAttribute("rejected", service.count(Decision.REJECTED));
        model.addAttribute("review", service.count(Decision.NEEDS_REVIEW));
        model.addAttribute("users", policy.users().stream().filter(u -> !u.isReviewer()).toList());
        model.addAttribute("sources", Source.values());
        model.addAttribute("policyVersion", policy.policy().version);
        if (!model.containsAttribute("form")) model.addAttribute("form", new RequestForm());
        return "dashboard";
    }

    @PostMapping("/requests")
    public String submit(@Valid @ModelAttribute("form") RequestForm form, BindingResult br, RedirectAttributes ra) {
        if (br.hasErrors()) {
            ra.addFlashAttribute("error", "Invalid input: " + br.getFieldErrors().stream()
                    .map(e -> e.getField() + " " + e.getDefaultMessage()).toList());
            return "redirect:/";
        }
        try {
            InstallRequest r = service.submit(form.requester, form.software, form.source, form.sourceUrl,
                    form.version, form.justification);
            return "redirect:/requests/" + r.getId();
        } catch (IllegalArgumentException e) {
            ra.addFlashAttribute("error", e.getMessage());
            return "redirect:/";
        }
    }

    @GetMapping("/requests/{id}")
    public String detail(@PathVariable Long id, Model model) {
        model.addAttribute("r", service.get(id));
        model.addAttribute("audit", service.auditFor(id));
        model.addAttribute("reviewers", policy.reviewers());
        model.addAttribute("decisions", Decision.values());
        return "detail";
    }

    @PostMapping("/requests/{id}/override")
    public String override(@PathVariable Long id, @RequestParam String reviewer, @RequestParam Decision decision,
                           @RequestParam String reason, RedirectAttributes ra) {
        try {
            service.override(id, reviewer, decision, reason);
            ra.addFlashAttribute("ok", "Override recorded in the audit trail.");
        } catch (IllegalArgumentException e) {
            ra.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/requests/" + id;
    }

    @PostMapping("/recheck")
    public String recheck(RedirectAttributes ra) {
        int flagged = service.recheckApproved("manual-recheck");
        ra.addFlashAttribute("ok", "Re-check complete: " + flagged + " approved request(s) pulled back for review.");
        return "redirect:/";
    }

    @GetMapping("/audit")
    public String audit(Model model) {
        model.addAttribute("audit", service.auditAll());
        return "audit";
    }

    // ---------------- JSON API (for scripts / results export)

    @GetMapping("/api/requests")
    @ResponseBody
    public List<InstallRequest> apiAll() { return service.all(); }

    @GetMapping("/api/requests/{id}")
    @ResponseBody
    public InstallRequest apiOne(@PathVariable Long id) { return service.get(id); }

    @PostMapping("/api/requests")
    @ResponseBody
    public ResponseEntity<?> apiSubmit(@Valid @RequestBody RequestForm form, BindingResult br) {
        if (br.hasErrors()) return ResponseEntity.badRequest().body(Map.of("error", "invalid input"));
        try {
            return ResponseEntity.ok(service.submit(form.requester, form.software, form.source, form.sourceUrl,
                    form.version, form.justification));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> notFound(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
    }
}
