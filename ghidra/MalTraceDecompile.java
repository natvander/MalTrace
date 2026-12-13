// Export a bounded static view of the function containing the requested RVA.
// @category MalTrace

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashSet;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class MalTraceDecompile extends HeadlessScript {
    private static String encode(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private String lineMap(DecompileResults result, Function function) throws Exception {
        var markup = result.getCCodeMarkup();
        if (markup == null) return "";
        final StringBuilder map = new StringBuilder();
        final var lines = DecompilerUtils.toLines(markup);
        int count = 0;
        for (ClangLine line : lines) {
            monitor.checkCancelled();
            if (count++ >= 256 || map.length() > 78000) {
                map.append("TRUNCATED");
                break;
            }
            var addresses = new LinkedHashSet<String>();
            var text = new StringBuilder(line.getIndentString());
            for (ClangToken token : line.getAllTokens()) {
                if (text.length() < 1200) {
                    final String value = token.getText();
                    if (value != null) text.append(value, 0, Math.min(value.length(), 1200 - text.length()));
                }
                Address address = token.getMinAddress();
                if (address != null && function.getBody().contains(address) && addresses.size() < 16) {
                    addresses.add(address.toString());
                }
            }
            map.append(line.getLineNumber()).append('|').append(String.join(",", addresses)).append('|')
                .append(encode(text.toString())).append('\n');
        }
        return map.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path output = Path.of(args[1]);
        Address address = currentProgram.getImageBase().add(Long.parseUnsignedLong(args[0], 16));
        boolean timedOut = analysisTimeoutOccurred();
        if (!currentProgram.getMemory().getExecuteSet().contains(address)) {
            Files.writeString(output, "INVALID_ADDRESS\n", StandardCharsets.UTF_8);
            return;
        }
        Function function = currentProgram.getFunctionManager().getFunctionContaining(address);
        if (function == null) {
            Files.writeString(output, timedOut ? "ANALYSIS_TIMEOUT\n" : "NO_FUNCTION\n", StandardCharsets.UTF_8);
            return;
        }

        DecompInterface engine = new DecompInterface();
        try {
            if (!engine.openProgram(currentProgram)) {
                Files.writeString(output, timedOut ? "ANALYSIS_TIMEOUT\n" : "UNAVAILABLE\n", StandardCharsets.UTF_8);
                return;
            }
            DecompileResults result = engine.decompileFunction(function, 20, monitor);
            if (result == null || !result.decompileCompleted() || result.getDecompiledFunction() == null) {
                Files.writeString(output, timedOut ? "ANALYSIS_TIMEOUT\n" : "UNAVAILABLE\n", StandardCharsets.UTF_8);
                return;
            }
            String code = result.getDecompiledFunction().getC();
            if (code == null || code.isBlank()) {
                Files.writeString(output, timedOut ? "ANALYSIS_TIMEOUT\n" : "UNAVAILABLE\n", StandardCharsets.UTF_8);
                return;
            }

            InstructionIterator instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
            StringBuilder assembly = new StringBuilder();
            int count = 0;
            while (instructions.hasNext() && count++ < 256) {
                monitor.checkCancelled();
                Instruction step = instructions.next();
                assembly.append(step.getAddress()).append("  ").append(step).append('\n');
            }
            if (instructions.hasNext()) assembly.append("[Additional instructions omitted]\n");
            if (code.length() > 60000) code = code.substring(0, 60000) + "\n[Additional pseudocode omitted]\n";
            String lineInfo = args.length > 2 && "code-lines".equals(args[2]) ? lineMap(result, function) : "";
            Files.writeString(output, (timedOut ? "PARTIAL\n" : "OK\n") + encode(function.getName()) + "\n" +
                function.getEntryPoint() + "\n" + encode(assembly.toString()) + "\n" + encode(code) + "\n" + encode(lineInfo) + "\n",
                StandardCharsets.UTF_8);
        } finally {
            engine.dispose();
        }
    }
}
