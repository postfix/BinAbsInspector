# ghidra_scripts

## Overview
Provides the Ghidra script entry point (`BinAbsInspector`) and its Swing configuration dialog (`ConfigDialog` / `ConfigDialog.form`, plus toolbar icon asset `keenlogo.gif`), both in the default package. `BinAbsInspector.run()` wires Ghidra's script runtime (headless or GUI) into `com.bai.*` by collecting configuration, initializing logging and function models, binding the active `Program` and `Architecture` into `GlobalState`, running interprocedural abstract interpretation (`InterSolver`), executing configured CWE checkers (`CheckerManager`), annotating findings in the Ghidra listing in GUI mode, and resetting `GlobalState`.

## Interface
- `[BinAbsInspector.java:@author]` Ghidra script metadata header: `@author Tencent KeenLab`
- `[BinAbsInspector.java:@category]` Ghidra script metadata header: `@category Analysis`
- `[BinAbsInspector.java:@keybinding]` Ghidra script metadata header: `@keybinding` (empty)
- `[BinAbsInspector.java:@menupath]` Ghidra script metadata header: `@menupath Analysis.BinAbsInspector`
- `[BinAbsInspector.java:@toolbar]` Ghidra script metadata header: `@toolbar keenlogo.gif`
- `[BinAbsInspector.java:BinAbsInspector]` `public class BinAbsInspector extends GhidraScript` (default package)
- `[BinAbsInspector.java:run]` `public void run() throws Exception` — Ghidra script entry point supporting headless (`isRunningHeadless()`) and GUI execution modes
- `[BinAbsInspector.java:prepareProgram]` `protected boolean prepareProgram()` — binds `currentProgram` and `this` (`FlatProgramAPI`) to `GlobalState` and verifies the program language is non-null
- `[BinAbsInspector.java:analyzeFromMain]` `protected boolean analyzeFromMain()` — resolves global `main` function and executes `InterSolver(entryFunction, true)`
- `[BinAbsInspector.java:analyzeFromAddress]` `protected boolean analyzeFromAddress(Address entryAddress)` — resolves the function at `entryAddress` and executes `InterSolver(entryFunction, false)`
- `[BinAbsInspector.java:analyze]` `protected boolean analyze()` — dispatches analysis from a configured entry address, or `main`, or fallback `GlobalState.eEntryFunction`
- `[ConfigDialog.java:ConfigDialog]` `public class ConfigDialog extends JDialog` (default package); constructor `public ConfigDialog(Config config)`
- `[ConfigDialog.java:showDialog]` `public void showDialog()` — packs, centers (`setLocationRelativeTo(null)`), and displays the modal dialog
- `[ConfigDialog.java:isSuccess]` `public boolean isSuccess()` — returns whether the user confirmed a valid configuration via OK
- `[ConfigDialog.java:$$$getRootComponent$$$]` `public JComponent $$$getRootComponent$$$()` — IntelliJ GUI Designer root accessor returning `contentPane`
- `[ConfigDialog.form:bind-to-class]` IntelliJ UI Designer form bound to `ConfigDialog` with components: `contentPane` (`JPanel`), `buttonOK` (`JButton`), `buttonCancel` (`JButton`), `kTextField` (`JTextField`), `callStringKTextField` (`JTextField`), `z3TimeouttextField` (`JTextField`), `addressTextField` (`JTextField`), `timeoutTextField` (`JTextField`), `debugCheckBox` (`JCheckBox`), `enableZ3CheckBox` (`JCheckBox`), `warningLabel` (`JLabel`), `checkerListScroll` (`JScrollPane`), `checkerList` (`JList`, `custom-create="true"` via `createUIComponents()`), `runAllCheckersCheckBox` (`JCheckBox`)

## Invariants
- `[BinAbsInspector.java:prepareProgram]` Returns `false` if `GlobalState.currentProgram.getLanguage() == null`.
- `[BinAbsInspector.java:analyzeFromMain]` Requires at least one global function named `"main"` (`functions != null && functions.size() > 0`) with `functions.get(0) != null`, and runs `InterSolver` with `isMain = true`.
- `[BinAbsInspector.java:analyzeFromAddress]` Returns `false` (logging an error) if `entryAddress == null` before calling `GlobalState.flatAPI.getFunctionAt(entryAddress)`, or if the resolved `entryFunction == null`, then constructs `InterSolver(entryFunction, false)`.
- `[BinAbsInspector.java:analyze]` Requires `GlobalState.currentProgram != null`. When `GlobalState.config.getEntryAddress() != null`, returns `analyzeFromAddress(entryAddress)` directly without falling back to `main` or `e_entry`. Otherwise requires `GlobalState.eEntryFunction = Utils.getEntryFunction()` to be non-null, attempts `analyzeFromMain()`, and falls back to `InterSolver(GlobalState.eEntryFunction, false)` if `analyzeFromMain()` returns `false`.
- `[BinAbsInspector.java:guiProcessResult]` No-op unless `GlobalState.config.isGUI()` is `true`.
- `[BinAbsInspector.java:run]` Early-returns without calling `GlobalState.reset()` if GUI dialog fails/cancels (`!dialog.isSuccess()`), `!Logging.init()`, `GlobalState.config.isEnableZ3() && !Utils.checkZ3Installation()`, `!prepareProgram()`, headless `!Utils.registerExternalFunctionsConfig(...)`, or `!analyze()`.
- `[ConfigDialog.java:ConfigDialog]` Dialog is modal (`setModal(true)`), `warningLabel` is hidden (`warningLabel.setVisible(false)`), `buttonOK` is the root default button, `defaultCloseOperation` is `DO_NOTHING_ON_CLOSE`, and both window close and `KeyEvent.VK_ESCAPE` invoke `onCancel()`.
- `[ConfigDialog.java:setupDefaultConfigs]` On initialization, `checkerList` is hidden, `runAllCheckersCheckBox` is selected, all checkers are loaded into `config`, and `checkerList` uses a custom toggle `DefaultListSelectionModel` with `visibleRowCount = 6`.
- `[ConfigDialog.java:updateConfig]` `kTextField`, `callStringKTextField`, `z3TimeouttextField`, and `timeoutTextField` must parse via `Integer.parseInt`, and non-empty `addressTextField` must parse via `Long.decode`; any `NumberFormatException` returns `false` (note: setters executed prior to the failing field have already mutated `config`).
- `[ConfigDialog.java:onOK]` Sets `isSuccess = true` and disposes the dialog only when `updateConfig()` returns `true`; otherwise sets `warningLabel` foreground to `Color.RED`, makes `warningLabel` visible, sets `isSuccess = false`, and leaves the dialog open.
- `[ConfigDialog.java:onCancel]` Sets `isSuccess = false` and disposes the dialog.

## Side Effects
- `[BinAbsInspector.java:run]` Mutates static `GlobalState` fields (`config`, `ghidraScript`, `arch`), initializes `Logging.init()` and `FunctionModelManager.initAll()`, executes `CheckerManager.runCheckers(GlobalState.config)`, and invokes `GlobalState.reset()` upon full completion.
- `[BinAbsInspector.java:run]` In headless mode, parses script arguments via `HeadlessParser.parseConfig(...)` and registers external functions via `Utils.registerExternalFunctionsConfig(GlobalState.currentProgram, GlobalState.config)`; in GUI mode, displays modal `ConfigDialog` and calls `Utils.loadCustomExternalFunctionFromLabelHistory(GlobalState.currentProgram)`.
- `[BinAbsInspector.java:prepareProgram]` Mutates `GlobalState.currentProgram` and `GlobalState.flatAPI`.
- `[BinAbsInspector.java:analyze]` Mutates `GlobalState.eEntryFunction` (when no entry address is configured), runs `InterSolver.run()`, and emits log messages via `Logging`.
- `[BinAbsInspector.java:analyzeFromMain]` Executes `InterSolver.run()` and logs info/error messages via `Logging`.
- `[BinAbsInspector.java:analyzeFromAddress]` Executes `InterSolver.run()` and logs info/error messages via `Logging`.
- `[BinAbsInspector.java:guiProcessResult]` Displays a Ghidra popup (`GlobalState.ghidraScript.popup(msg)`), logs summary/warnings via `Logging`, and mutates the active Ghidra program listing at each `CWEReport` address by setting background color to `Color.RED` (`setBackgroundColor`) and setting EOL comments (`setEOLComment`).
- `[ConfigDialog.java:setupDefaultConfigs]` Mutates the passed `Config` instance during construction via `CheckerManager.loadAllCheckers(config)`.
- `[ConfigDialog.java:ConfigDialog]` Toggling `runAllCheckersCheckBox` mutates `config` via `CheckerManager.loadAllCheckers(config)` or `config.clearCheckers()` and updates `checkerList` visibility and selection.
- `[ConfigDialog.java:updateConfig]` Mutates `config` in place (`setK`, `setCallStringK`, `setZ3TimeOut`, `setTimeout`, `setEntryAddress`, `setDebug`, `setEnableZ3`, `addChecker`).
- `[ConfigDialog.java:showDialog]` Displays a modal Swing `JDialog` window on screen; `onOK()` and `onCancel()` dispose the window.

## Verification
- Run: `./gradlew test` (requires `GHIDRA_INSTALL_DIR` set per `build.gradle`; integration tests via `./gradlew integrationTest`)
