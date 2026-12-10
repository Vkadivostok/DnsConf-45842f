package com.novibe.dns.next_dns;

import com.novibe.common.DnsTaskRunner;
import com.novibe.common.exception.ProcessException;
import com.novibe.common.util.EnvParser;
import com.novibe.common.util.Log;
import com.novibe.dns.next_dns.service.NextDnsDenyService;
import com.novibe.dns.next_dns.service.NextDnsRewriteService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;

import static com.novibe.common.config.EnvironmentVariables.BLOCK;
import static com.novibe.common.config.EnvironmentVariables.REDIRECT;

@Service
@RequiredArgsConstructor
public class NextDnsTaskRunner extends DnsTaskRunner {

    private final NextDnsRewriteService nextDnsRewriteService;
    private final NextDnsDenyService nextDnsDenyService;

    @Override
    public void greetingMessage() {
        Log.global("Setting up Profile " + dnsProfile.number() + " (NextDNS)");
    }

    @Override
    protected void process() {
        List<String> blockSources = EnvParser.parse(BLOCK);
        List<String> rewriteSources = EnvParser.parse(REDIRECT);
        if (blockSources.isEmpty() && rewriteSources.isEmpty()) {
            throw new ProcessException("No list sources configured; no changes made.");
        }

        NextDnsRewriteService.RewritePlan rewrites = null;
        if (!rewriteSources.isEmpty()) {
            Log.step("Prepare rewrite plan (read only)");
            rewrites = nextDnsRewriteService.prepare(overrideListsLoader.fetchWebsites(rewriteSources));
            Log.common("Rewrite plan: current=%s, remove=%s, add=%s, projected=%s".formatted(
                    rewrites.currentCount(), rewrites.deleteIds().size(), rewrites.creates().size(), rewrites.finalCount()));
            rewrites.requireCapacity();
        }

        List<String> blocks = List.of();
        if (!blockSources.isEmpty()) {
            Log.step("Prepare denylist plan (read only)");
            var rawBlocks = blockListsLoader.fetchWebsites(blockSources);
            if (rawBlocks.isEmpty()) {
                throw new ProcessException("Block sources yielded no usable entries; refusing to change this profile.");
            }
            blocks = nextDnsDenyService.omitExistingDenys(rawBlocks);
            Log.common("Denylist plan: add=" + blocks.size());
        }

        if (Boolean.parseBoolean(System.getenv("NEXTDNS_DRY_RUN"))) {
            Log.common("Dry run: no NextDNS changes made.");
            return;
        }

        if (rewrites != null) {
            nextDnsRewriteService.apply(rewrites);
        }
        if (!blocks.isEmpty()) {
            nextDnsDenyService.saveDenyList(blocks);
        }
    }

    @Override
    protected void finishMessage() {
        Log.global("Profile " + dnsProfile.number() + " (NextDNS) completed");
    }
}