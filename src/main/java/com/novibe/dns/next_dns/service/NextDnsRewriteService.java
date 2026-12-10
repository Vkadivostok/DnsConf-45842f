package com.novibe.dns.next_dns.service;

import com.novibe.common.data_sources.HostsOverrideListsLoader;
import com.novibe.common.exception.ProcessException;
import com.novibe.common.service.ExcludeRedirectCheckService;
import com.novibe.common.util.Log;
import com.novibe.dns.next_dns.http.NextDnsRateLimitedApiProcessor;
import com.novibe.dns.next_dns.http.NextDnsRewriteClient;
import com.novibe.dns.next_dns.http.dto.request.CreateRewriteDto;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

@Service
@RequiredArgsConstructor
public class NextDnsRewriteService {
    private static final int REWRITE_LIMIT = 500;

    private final NextDnsRewriteClient nextDnsRewriteClient;
    private final ExcludeRedirectCheckService excludeRedirectCheckService;

    public record RewritePlan(List<String> deleteIds, List<HostsOverrideListsLoader.BypassRoute> creates,
                              int currentCount, int finalCount) {
        public void requireCapacity() {
            if (finalCount > REWRITE_LIMIT) {
                throw new ProcessException("NextDNS rewrite limit: projected " + finalCount
                        + " records exceeds " + REWRITE_LIMIT + ". No writes were attempted for this profile.");
            }
        }
    }

    public RewritePlan prepare(List<HostsOverrideListsLoader.BypassRoute> overrides) {
        Log.io("Fetching existing rewrites from NextDNS");
        var existing = nextDnsRewriteClient.fetchRewrites();
        var result = plan(existing, overrides, excludeRedirectCheckService::shouldExclude);
        if (Boolean.parseBoolean(System.getenv("NEXTDNS_DRY_RUN"))) {
            long candidates = countSameAnswerDescendants(existing, result);
            Log.common("Rewrite audit: same-answer descendant candidates=%s, projected if validated=%s"
                    .formatted(candidates, result.finalCount() - candidates));
        }
        return result;
    }

    static long countSameAnswerDescendants(List<RewriteDto> existing, RewritePlan plan) {
        var deleted = new java.util.HashSet<>(plan.deleteIds());
        Map<String, List<String>> finalAnswers = new LinkedHashMap<>();
        for (var rule : existing) {
            if (!deleted.contains(rule.id())) {
                finalAnswers.computeIfAbsent(rule.name(), ignored -> new ArrayList<>()).add(rule.content());
            }
        }
        for (var route : plan.creates()) {
            finalAnswers.computeIfAbsent(route.website(), ignored -> new ArrayList<>()).add(route.ip());
        }
        return finalAnswers.entrySet().stream().filter(entry -> {
            String name = entry.getKey();
            var answers = entry.getValue();
            if (answers.size() != 1) return false;
            for (int dot = name.indexOf('.'); dot >= 0; dot = name.indexOf('.', dot + 1)) {
                var parent = finalAnswers.get(name.substring(dot + 1));
                if (parent != null) return parent.size() == 1 && parent.getFirst().equals(answers.getFirst());
            }
            return false;
        }).count();
    }

    static RewritePlan plan(List<RewriteDto> existing, List<HostsOverrideListsLoader.BypassRoute> overrides,
                            Predicate<String> excluded) {
        if (overrides.isEmpty()) {
            throw new ProcessException("Rewrite sources yielded no usable entries; refusing to change this profile.");
        }
        Map<String, HostsOverrideListsLoader.BypassRoute> desired = new LinkedHashMap<>();
        for (var route : overrides) {
            if (!excluded.test(route.website())) {
                desired.putIfAbsent(route.website(), route);
            }
        }

        Map<String, HostsOverrideListsLoader.BypassRoute> pending = new LinkedHashMap<>(desired);
        List<String> deleteIds = new ArrayList<>();
        for (var rule : existing) {
            if (excluded.test(rule.name())) {
                deleteIds.add(rule.id());
                continue;
            }
            var want = desired.get(rule.name());
            if (want != null) {
                if (want.ip().equals(rule.content())) {
                    pending.remove(rule.name());
                } else {
                    deleteIds.add(rule.id());
                }
            }
        }

        return new RewritePlan(List.copyOf(deleteIds), List.copyOf(pending.values()),
                existing.size(), existing.size() - deleteIds.size() + pending.size());
    }

    public void apply(RewritePlan plan) {
        plan.requireCapacity();
        if (!plan.deleteIds().isEmpty()) {
            Log.io("Removing %s outdated or excluded rewrites".formatted(plan.deleteIds().size()));
            NextDnsRateLimitedApiProcessor.callApi(plan.deleteIds(), nextDnsRewriteClient::deleteRewriteById);
        }
        if (!plan.creates().isEmpty()) {
            Log.io("Adding %s new or changed rewrites".formatted(plan.creates().size()));
            var requests = plan.creates().stream()
                    .map(route -> new CreateRewriteDto(route.website(), route.ip())).toList();
            NextDnsRateLimitedApiProcessor.callApi(requests, nextDnsRewriteClient::saveRewrite);
        }
    }
}