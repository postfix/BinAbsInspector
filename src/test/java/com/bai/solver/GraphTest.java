package com.bai.solver;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import ghidra.program.model.listing.Function;
import java.util.ArrayList;
import java.util.List;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class GraphTest  {

    static final int DEFAULT_TEST_SIZE = 100;

    public void floyd(boolean[][] g) {
        for (int k = 0; k < DEFAULT_TEST_SIZE; k++) {
            for (int i = 0; i < DEFAULT_TEST_SIZE; i++) {
                for (int j = 0; j < DEFAULT_TEST_SIZE; j++) {
                    if (g[i][k] && g[k][j]) {
                        g[i][j] = true;
                    }
                }
            }
        }
    }

    CallGraph callGraph = null;
    CFG cfg = null;

    @Before
    public void setUp() throws Exception {
        CallGraph.resetPool();
        callGraph = CallGraph.getCallGraph(Mockito.mock(Function.class));
    }

    @After
    public void tearDown() {
        CallGraph.resetPool();
    }


    @Test
    public void testAddEdge() {
        Function src = Mockito.mock(Function.class);
        Function dst = Mockito.mock(Function.class);
        callGraph.addEdge(src, dst);
        System.out.print("from " + src);
        System.out.println(" to " + dst);

        Function expSrc = callGraph.getPreds(dst).get(0);
        Function expDst = callGraph.getSuccs(src).get(0);

        assertEquals(expSrc, src);
        assertEquals(expDst, dst);
    }

    @Test
    public void testResetSuccs() {
        Function f1 = Mockito.mock(Function.class);
        Function f2 = Mockito.mock(Function.class);
        Function f3 = Mockito.mock(Function.class);
        callGraph.addEdge(f1, f2);
        callGraph.addEdge(f1, f3);

        callGraph.resetSuccs(f1);
        assertEquals(0, callGraph.getSuccs(f1).size());
    }



    @Test
    public void testResetPreds() {
        Function f1 = Mockito.mock(Function.class);
        Function f2 = Mockito.mock(Function.class);
        Function f3 = Mockito.mock(Function.class);
        callGraph.addEdge(f2, f1);
        callGraph.addEdge(f3, f1);
        callGraph.resetPreds(f1);
        assertEquals(0, callGraph.getSuccs(f1).size());
    }


    @Test
    public void testHasPath() {
        Function f1 = Mockito.mock(Function.class);
        Function f2 = Mockito.mock(Function.class);
        Function f3 = Mockito.mock(Function.class);
        Function f4 = Mockito.mock(Function.class);
        callGraph.addEdge(f1, f2);
        callGraph.addEdge(f2, f3);
        callGraph.addEdge(f3, f4);
        System.out.println(callGraph.hasPath(f4, f1));

    }

    @Test
    public void testDeleteEdgeAbsentNodesDoesNotInsert() {
        Function f1 = Mockito.mock(Function.class);
        Function f2 = Mockito.mock(Function.class);
        Function f3 = Mockito.mock(Function.class);

        int initialSum = callGraph.sum;
        callGraph.deleteEdge(f1, f2);

        assertEquals(initialSum, callGraph.sum);
        assertFalse(callGraph.nodeToIdMap.containsKey(f1));
        assertFalse(callGraph.nodeToIdMap.containsKey(f2));
        assertFalse(callGraph.idToNodeMap.containsValue(f1));
        assertFalse(callGraph.idToNodeMap.containsValue(f2));
        assertFalse(callGraph.hasPath(f1, f2));

        callGraph.addEdge(f1, f2);
        int sumAfterAdd = callGraph.sum;
        callGraph.deleteEdge(f1, f3);

        assertEquals(sumAfterAdd, callGraph.sum);
        assertFalse(callGraph.nodeToIdMap.containsKey(f3));
        assertFalse(callGraph.idToNodeMap.containsValue(f3));
        assertTrue(callGraph.hasPath(f1, f2));
    }

    @Test
    public void testDeleteEdgePrunesIsolatedNodes() {
        Function f1 = Mockito.mock(Function.class);
        Function f2 = Mockito.mock(Function.class);

        callGraph.addEdge(f1, f2);
        assertTrue(callGraph.hasPath(f1, f2));

        callGraph.deleteEdge(f1, f2);

        assertFalse(callGraph.nodeToIdMap.containsKey(f1));
        assertFalse(callGraph.nodeToIdMap.containsKey(f2));
        assertFalse(callGraph.idToNodeMap.containsValue(f1));
        assertFalse(callGraph.idToNodeMap.containsValue(f2));
        assertFalse(callGraph.hasPath(f1, f2));

        callGraph.addEdge(f1, f2);
        assertTrue(callGraph.nodeToIdMap.containsKey(f1));
        assertTrue(callGraph.nodeToIdMap.containsKey(f2));
        assertTrue(callGraph.hasPath(f1, f2));
    }


    @Test
    public void testFinal() {

        boolean[][] g = new boolean[DEFAULT_TEST_SIZE][DEFAULT_TEST_SIZE];// comparison graph
        ArrayList<Function> functions = new ArrayList<>();
        for (int i = 0; i < DEFAULT_TEST_SIZE; i++) {
            functions.add(Mockito.mock(Function.class));
        }
        //init a complete graph
        for (int i = 0; i < DEFAULT_TEST_SIZE; i++) {
            for (int j = 0; j < DEFAULT_TEST_SIZE; j++) {
                callGraph.addEdge(functions.get(i), functions.get(j));
                g[i][j] = true;
            }
        }

        // random operation
        for (int i = 0; i < 50; i++) {
            int rand = (int) (Math.random() * 10);
            rand = rand % 2;//opt
            int k = (int) (Math.random() * 100);
            k = k % DEFAULT_TEST_SIZE;//node
            if (rand == 1) {
                //reset succs of node k
                callGraph.resetSuccs(functions.get(k));
                for (int j = 0; j < DEFAULT_TEST_SIZE; j++) {
                    g[k][j] = false;
                }
            } else {
                //reset preds of node k
                callGraph.resetPreds(functions.get(k));
                for (int j = 0; j < DEFAULT_TEST_SIZE; j++) {
                    g[j][k] = false;
                }
            }
        }
        //random add and sub edges
        for (int i = 1; i <= 100; i++) {
            int u = (int) (Math.random() * 100);
            int v = (int) (Math.random() * 100);
            u %= DEFAULT_TEST_SIZE;
            v %= DEFAULT_TEST_SIZE;
            int opt = (int) (Math.random() * 100);
            opt %= 2;//opt 1 stand for addCallEdge and 2 stand for deleteCallEdge
            if (opt == 1) {
                callGraph.addEdge(functions.get(u), functions.get(v));
                g[u][v] = true;
            } else {
                callGraph.deleteEdge(functions.get(u), functions.get(v));
                g[u][v] = false;
            }
        }
        //run the floyd to get the graph reachability(graph g)

        floyd(g);

        //compare the two graph
        for (int i = 0; i < DEFAULT_TEST_SIZE; i++) {
            for (int j = 0; j < DEFAULT_TEST_SIZE; j++) {
                assertEquals(g[i][j], callGraph.hasPath(functions.get(i), functions.get(j)));
                System.out.println(i + " -> " + j + " exp:" + g[i][j] + " act:" + callGraph.hasPath(functions.get(i),
                        functions.get(j)));
            }
        }
    }

    private static final class TestGraph extends GraphBase<String> {
        boolean isChanged() {
            return changed;
        }

        void clearChanged() {
            changed = false;
        }
    }

    @Test
    public void testReadOnlyQueriesDoNotMutateGraph() {
        TestGraph graph = new TestGraph();
        graph.addEdge("A", "B");
        graph.clearChanged();
        long genBefore = graph.getGeneration();
        int sumBefore = graph.sum;

        assertFalse(graph.containsNode("MISSING"));
        assertTrue(graph.getSuccs("MISSING").isEmpty());
        assertTrue(graph.getPreds("MISSING").isEmpty());
        assertFalse(graph.hasPath("MISSING", "A"));
        assertFalse(graph.hasPath("A", "MISSING"));
        assertFalse(graph.isReachable("MISSING", "MISSING", true));

        assertFalse(graph.containsNode("MISSING"));
        assertFalse(graph.nodeToIdMap.containsKey("MISSING"));
        assertEquals(sumBefore, graph.sum);
        assertEquals(genBefore, graph.getGeneration());
        assertFalse(graph.isChanged());
    }

    @Test
    public void testExplicitNodesSurviveDeleteEdgeWhileImplicitNodesPrune() {
        TestGraph graph = new TestGraph();
        assertTrue(graph.addNode("EXPLICIT_A"));
        assertFalse(graph.addNode("EXPLICIT_A"));
        graph.getNode("EXPLICIT_B");

        graph.addEdge("EXPLICIT_A", "IMPLICIT_C");
        graph.addEdge("EXPLICIT_B", "IMPLICIT_D");

        graph.deleteEdge("EXPLICIT_A", "IMPLICIT_C");
        assertTrue(graph.containsNode("EXPLICIT_A"));
        assertFalse(graph.containsNode("IMPLICIT_C"));

        graph.deleteEdge("EXPLICIT_B", "IMPLICIT_D");
        assertTrue(graph.containsNode("EXPLICIT_B"));
        assertFalse(graph.containsNode("IMPLICIT_D"));
    }

    @Test
    public void testDuplicateAddEdgePreservesChangedFlagAndGeneration() {
        TestGraph graph = new TestGraph();
        graph.addEdge("A", "B");
        assertTrue(graph.isChanged());
        long genAfterFirst = graph.getGeneration();

        // Duplicate edge while changed == true must NOT clear changed to false.
        graph.addEdge("A", "B");
        assertTrue(graph.isChanged());
        assertEquals(genAfterFirst, graph.getGeneration());

        // Duplicate edge while changed == false must leave changed == false.
        graph.clearChanged();
        graph.addEdge("A", "B");
        assertFalse(graph.isChanged());
        assertEquals(genAfterFirst, graph.getGeneration());
    }

    @Test
    public void testIsReachableReflexiveVsHasPathCycle() {
        TestGraph graph = new TestGraph();
        graph.addNode("ISOLATED");
        graph.addEdge("X", "Y");
        graph.addEdge("Y", "X");

        assertTrue(graph.isReachable("ISOLATED", "ISOLATED", true));
        assertFalse(graph.isReachable("ISOLATED", "ISOLATED", false));
        assertFalse(graph.hasPath("ISOLATED", "ISOLATED"));

        assertTrue(graph.isReachable("X", "X", true));
        assertTrue(graph.isReachable("X", "X", false));
        assertTrue(graph.hasPath("X", "X"));

        assertFalse(graph.isReachable("ABSENT", "ABSENT", true));
    }

    @Test
    public void testGenerationCounterAndRemoveNode() {
        TestGraph graph = new TestGraph();
        long g0 = graph.getGeneration();
        graph.addNode("A");
        long g1 = graph.getGeneration();
        assertTrue(g1 > g0);

        graph.addEdge("A", "B");
        graph.addEdge("B", "C");
        long g2 = graph.getGeneration();
        assertTrue(g2 > g1);

        // No-op deleteEdge and no-op removeNode must not advance generation.
        graph.deleteEdge("A", "C");
        assertEquals(g2, graph.getGeneration());
        assertFalse(graph.removeNode("NON_EXISTENT"));
        assertEquals(g2, graph.getGeneration());

        // Removing B disconnects A->B and B->C and prunes implicit isolated C, keeping explicit A.
        assertTrue(graph.removeNode("B"));
        long g3 = graph.getGeneration();
        assertTrue(g3 > g2);
        assertTrue(graph.containsNode("A"));
        assertFalse(graph.containsNode("B"));
        assertFalse(graph.containsNode("C"));
        assertEquals(List.of(), graph.getSuccs("A"));

        // resetPreds / resetSuccs advance generation on real removals.
        graph.addEdge("A", "D");
        graph.addEdge("E", "A");
        long g4 = graph.getGeneration();
        graph.resetSuccs("A");
        long g5 = graph.getGeneration();
        assertTrue(g5 > g4);
        graph.resetPreds("A");
        long g6 = graph.getGeneration();
        assertTrue(g6 > g5);
    }
}
