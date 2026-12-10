// Headless post-analysis worker script delegating strictly to com.bai.worker.WorkerRunner (§5).

import com.bai.contract.WorkerCandidate;
import com.bai.worker.WorkerRunner;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.util.Msg;

/**
 * Ghidra headless {@code -postScript} executed after auto-analysis completes.
 * Delegates orchestration, state transitions, atomic candidate emission, and cleanup
 * to {@link WorkerRunner#runFromHeadless}.
 */
public class BinAbsInspectorWorker extends HeadlessScript {

    @Override
    protected void run() throws Exception {
        WorkerCandidate candidate = WorkerRunner.runFromHeadless(currentProgram, monitor);
        if (candidate != null && candidate.execution() != null) {
            Msg.info(
                    this,
                    "BinAbsInspector worker completed with outcome="
                            + candidate.execution().outcome()
                            + ", reason="
                            + candidate.execution().reasonCode());
        }
    }
}
