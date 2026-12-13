// Export a bounded assembly index from one static analysis pass.
// @category MalTrace
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class MalTraceIndex extends HeadlessScript {
    private static String encode(String text, int max) {
        text = text.replaceAll("[\\p{Cntrl}]", " ").trim();
        if (text.isEmpty()) text = "(unnamed)";
        if (text.length() > max) text = text.substring(0, max);
        return Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public void run() throws Exception {
        var dest = Path.of(getScriptArgs()[0]);
        var manager = currentProgram.getFunctionManager();
        var imageBase = currentProgram.getImageBase();
        var functions = manager.getFunctions(true);
        var listing = currentProgram.getListing();
        var executable = currentProgram.getMemory().getExecuteSet();
        var data = new StringBuilder();
        boolean partial = analysisTimeoutOccurred();
        int count = 0;
        while (functions.hasNext()) {
            if (monitor.isCancelled()) { partial = true; break; }
            Function f = functions.next();
            var entry = f.getEntryPoint();
            if (!executable.contains(entry) || !entry.getAddressSpace().equals(imageBase.getAddressSpace())) continue;
            long rva = entry.subtract(imageBase);
            if (rva < 0 || rva > 0xffffffffL) continue;
            if (count++ >= 72) { partial = true; break; }
            var instructions = listing.getInstructions(f.getBody(), true);
            var rows = new StringBuilder();
            int n = 0;
            while (n < 96 && instructions.hasNext() && !monitor.isCancelled()) {
                Instruction ins = instructions.next();
                rows.append("I|").append(ins.getAddress()).append('|').append(encode(ins.toString(), 240)).append('\n');
                n++;
            }
            boolean trunc = instructions.hasNext() || monitor.isCancelled();
            data.append("F|").append(Long.toHexString(rva)).append('|').append(f.isThunk() ? "1" : "0")
                .append('|').append(trunc ? "1" : "0").append('|').append(encode(f.getName(),180)).append('\n').append(rows);
        }
        Files.writeString(dest, (partial ? "PARTIAL\n" : "OK\n") + data, StandardCharsets.UTF_8);
    }
}
