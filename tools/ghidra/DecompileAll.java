// Decompiles every function to one file each, plus index.tsv (address, size, name, callers, callees, strings).
// Script argument: output directory.
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.stream.*;

public class DecompileAll extends GhidraScript {
    @Override public void run() throws Exception {
        Path out = Paths.get(getScriptArgs()[0]);
        Files.createDirectories(out);
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        try (PrintWriter idx = new PrintWriter(Files.newBufferedWriter(out.resolve("index.tsv")))) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                MemoryBlockName: {
                    if (".imports".equals(currentProgram.getMemory().getBlock(f.getEntryPoint()).getName())) break MemoryBlockName;
                    Set<String> strs = new LinkedHashSet<>();
                    for (Instruction in : currentProgram.getListing().getInstructions(f.getBody(), true))
                        for (Reference r : in.getReferencesFrom()) {
                            Data d = currentProgram.getListing().getDataAt(r.getToAddress());
                            if (d != null && d.hasStringValue()) strs.add(String.valueOf(d.getValue()).replaceAll("\\s+", " "));
                        }
                    String names = f.getCalledFunctions(monitor).stream().map(Function::getName).sorted().collect(Collectors.joining(","));
                    idx.println(f.getEntryPoint() + "\t" + f.getBody().getNumAddresses() + "\t" + f.getName() + "\t"
                        + f.getCallingFunctions(monitor).size() + "\t" + names + "\t" + String.join(" | ", strs));
                    DecompileResults r = di.decompileFunction(f, 120, monitor);
                    String c = r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// FAILED: " + r.getErrorMessage();
                    Files.writeString(out.resolve(f.getEntryPoint() + "_" + f.getName().replaceAll("[^A-Za-z0-9_]", "_") + ".c"), c);
                }
            }
        }
    }
}
