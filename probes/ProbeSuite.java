import java.io.ByteArrayOutputStream;
import java.util.Enumeration;
import javax.microedition.io.file.FileSystemRegistry;
import net.rim.blackberry.api.homescreen.HomeScreen;
import net.rim.blackberry.api.phone.Phone;
import net.rim.device.api.compress.GZIPOutputStream;
import net.rim.device.api.crypto.MD5Digest;
import net.rim.device.api.crypto.SHA1Digest;
import net.rim.device.api.crypto.SHA256Digest;
import net.rim.device.api.database.DatabaseFactory;
import net.rim.device.api.io.URI;
import net.rim.device.api.notification.NotificationsManager;
import net.rim.device.api.system.CodeModuleManager;
import net.rim.device.api.system.DeviceInfo;
import net.rim.device.api.system.Memory;
import net.rim.device.api.system.MemoryStats;
import net.rim.device.api.system.PersistentObject;
import net.rim.device.api.system.PersistentStore;
import net.rim.device.api.ui.Field;
import net.rim.device.api.ui.Font;
import net.rim.device.api.ui.UiApplication;
import net.rim.device.api.ui.component.ButtonField;
import net.rim.device.api.ui.component.GaugeField;
import net.rim.device.api.ui.component.LabelField;
import net.rim.device.api.ui.component.RichTextField;
import net.rim.device.api.ui.component.SeparatorField;
import net.rim.device.api.ui.container.HorizontalFieldManager;
import net.rim.device.api.ui.container.MainScreen;
import net.rim.device.api.ui.container.VerticalFieldManager;

public final class ProbeSuite {
    private static final int TOTAL = 18;
    private static final String[] NAMES = {
        "RRI51", "RCR.SHA256", "RCR.SHA1", "RCR.MD5",
        "RRT.FS", "RRT.DBroot", "RRT.DBexists", "RRT.GZIP", "RRT.Persist", "RRT.Registry",
        "RBB.DevName", "RBB.Theme", "RBB.Phone", "RBB.Notify",
        "MEM.cheap", "MEM.transient", "MEM.persistent", "MEM.object"
    };
    private static final long STORE_KEY = 0x4242535549544501L;

    private final MainScreen screen = new MainScreen();
    private LabelField summary;
    private GaugeField progress;
    private CategoryField[] categories;
    private int completed;
    private int passed;
    private boolean running;

    static final class Stats extends net.rim.vm.MemStats { }

    final class CategoryField extends VerticalFieldManager {
        private final String title;
        private final ButtonField header;
        private final VerticalFieldManager body = new VerticalFieldManager();
        private int checks;
        private int passes;
        private boolean expanded;

        CategoryField(String title) {
            super(Field.USE_ALL_WIDTH);
            this.title = title;
            header = new ButtonField("", ButtonField.CONSUME_CLICK);
            header.setRunnable(new Runnable() {
                public void run() { setExpanded(!expanded); }
            });
            add(header);
            refreshHeader();
        }

        void addResult(int index, String name, boolean ok, long elapsed, String detail) {
            checks++;
            if (ok) passes++;
            body.add(new ProbeRow(index, name, ok, elapsed, detail));
            body.add(new SeparatorField());
            refreshHeader();
            if (!ok) setExpanded(true);
        }

        void setExpanded(boolean value) {
            if (expanded == value) return;
            expanded = value;
            if (expanded) add(body);
            else delete(body);
            refreshHeader();
            invalidate();
        }

        private void refreshHeader() {
            header.setLabel((expanded ? "[-] " : "[+] ") + title
                            + "  " + passes + "/" + checks);
        }
    }

    static final class ProbeRow extends VerticalFieldManager {
        ProbeRow(int index, String name, boolean ok, long elapsed, String detail) {
            super(Field.USE_ALL_WIDTH);
            LabelField heading = new LabelField(index + "/18  " + name
                                                + "  " + (ok ? "PASS" : "FAIL"),
                                                Field.USE_ALL_WIDTH);
            heading.setFont(Font.getDefault().derive(Font.BOLD));
            add(heading);
            add(new RichTextField("Status: " + (ok ? "PASS" : "FAIL")
                                  + "\nElapsed: " + elapsed + " ms"
                                  + "\nDetail: " + detail, Field.NON_FOCUSABLE));
        }
    }

    public static void main(String[] args) {
        ProbeSuite suite = new ProbeSuite();
        UiApplication.getUiApplication().pushScreen(suite.screen);
        suite.buildView();
    }

    private synchronized void startRun() {
        if (running) return;
        running = true;
        completed = 0;
        passed = 0;
        buildView();
        Thread worker = new Thread() {
            public void run() { runSuite(); }
        };
        worker.start();
    }

    private void buildView() {
        screen.deleteAll();
        screen.setTitle("BB9900 Probe Suite");
        LabelField banner = new LabelField("Restricted API validation", Field.FIELD_HCENTER);
        banner.setFont(Font.getDefault().derive(Font.BOLD));
        screen.setBanner(banner);
        summary = new LabelField("Ready - choose Run checks", Field.USE_ALL_WIDTH);
        summary.setFont(Font.getDefault().derive(Font.BOLD));
        screen.setStatus(summary);
        progress = new GaugeField("Progress", 0, TOTAL, 0, GaugeField.PERCENT);
        screen.add(progress);
        screen.add(new SeparatorField());

        HorizontalFieldManager controls = new HorizontalFieldManager(Field.FIELD_HCENTER);
        ButtonField expand = new ButtonField("Expand all", ButtonField.CONSUME_CLICK);
        expand.setRunnable(new Runnable() {
            public void run() { setAllExpanded(true); }
        });
        ButtonField collapse = new ButtonField("Collapse all", ButtonField.CONSUME_CLICK);
        collapse.setRunnable(new Runnable() {
            public void run() { setAllExpanded(false); }
        });
        controls.add(expand);
        controls.add(collapse);
        screen.add(controls);
        screen.add(new SeparatorField());

        categories = new CategoryField[] {
            new CategoryField("Signing and crypto"),
            new CategoryField("Filesystem and runtime"),
            new CategoryField("System APIs"),
            new CategoryField("Memory safety")
        };
        for (int i = 0; i < categories.length; i++) screen.add(categories[i]);
        screen.add(new SeparatorField());
        ButtonField rerun = new ButtonField("Run checks", ButtonField.CONSUME_CLICK);
        rerun.setRunnable(new Runnable() {
            public void run() { startRun(); }
        });
        screen.add(rerun);
    }

    private void setAllExpanded(boolean expanded) {
        for (int i = 0; i < categories.length; i++) categories[i].setExpanded(expanded);
    }

    private void runSuite() {
        for (int id = 0; id < TOTAL; id++) {
            CategoryField category;
            if (id < 4) category = categories[0];
            else if (id < 10) category = categories[1];
            else if (id < 14) category = categories[2];
            else category = categories[3];
            check(category, id);
        }
        final boolean ok = passed == TOTAL;
        running = false;
        System.out.println("SUITE|" + (ok ? "PASS" : "FAIL") + "|" + passed + "/" + TOTAL);
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() {
                summary.setText((ok ? "PASS " : "FAIL ") + passed + "/" + TOTAL
                                + (ok ? " - all checks passed" : " - expand failures"));
            }
        });
    }

    private String runCheck(int id) throws Throwable {
        switch (id) {
        case 0:
            int handle = CodeModuleManager.getModuleHandleForObject(ProbeSuite.this);
            if (!CodeModuleManager.verifySignature(handle, 51, null))
                throw new RuntimeException("verifySignature(51)=false");
            return "verifySignature(51)=true";
        case 1: {
            SHA256Digest digest = new SHA256Digest();
            digest.update(new byte[]{97, 98, 99});
            byte[] result = digest.getDigest();
            if (result.length != 32 || result[0] != (byte) 0xBA)
                throw new RuntimeException("bad SHA-256 test vector");
            return "abc test vector";
        }
        case 2: {
            SHA1Digest digest = new SHA1Digest();
            digest.update(new byte[]{97, 98, 99});
            byte[] result = digest.getDigest();
            if (result.length != 20 || result[0] != (byte) 0xA9)
                throw new RuntimeException("bad SHA-1 test vector");
            return "abc test vector";
        }
        case 3: {
            MD5Digest digest = new MD5Digest();
            digest.update(new byte[]{97, 98, 99});
            byte[] result = digest.getDigest();
            if (result.length != 16 || result[0] != (byte) 0x90)
                throw new RuntimeException("bad MD5 test vector");
            return "abc test vector";
        }
        case 4: {
            Enumeration roots = FileSystemRegistry.listRoots();
            int count = 0;
            while (roots.hasMoreElements()) { roots.nextElement(); count++; }
            if (count == 0) throw new RuntimeException("no filesystem roots");
            return "roots=" + count;
        }
        case 5: {
            String root = DatabaseFactory.getDefaultRoot();
            if (root == null || root.length() == 0) throw new RuntimeException("empty root");
            return "default root available";
        }
        case 6: {
            boolean exists = DatabaseFactory.exists(URI.create(
                "file:///store/home/user/bb9900-probe-suite/nonexistent.db"));
            return "exists=" + exists;
        }
        case 7: {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            GZIPOutputStream gzip = new GZIPOutputStream(bytes);
            gzip.write(new byte[]{97, 98, 99});
            gzip.close();
            if (bytes.size() == 0) throw new RuntimeException("empty gzip stream");
            return "bytes=" + bytes.size();
        }
        case 8: {
            PersistentObject store = PersistentStore.getPersistentObject(STORE_KEY);
            try {
                store.setContents("suite");
                if (!"suite".equals(store.getContents()))
                    throw new RuntimeException("persistent readback mismatch");
                return "write/read/clear";
            } finally {
                try { store.setContents(null); } catch (Throwable ignored) { }
            }
        }
        case 9: {
            int module = CodeModuleManager.getModuleHandleForObject(ProbeSuite.this);
            return "flags=0x" + Integer.toHexString(CodeModuleManager.getModuleFlags(module));
        }
        case 10: {
            String name = DeviceInfo.getDeviceName();
            return name == null ? "null" : "length=" + name.length();
        }
        case 11: {
            String name = HomeScreen.getActiveThemeName();
            return name == null ? "null" : "length=" + name.length();
        }
        case 12: {
            String number = Phone.getDevicePhoneNumber(false);
            return number == null ? "null" : "length=" + number.length();
        }
        case 13: {
            int volume = NotificationsManager.getMasterNotificationVolume();
            return "volume=" + volume + " vibrateOnly="
                + NotificationsManager.isVibrateOnly();
        }
        case 14: {
            MemoryStats stats = Memory.getTransientStats();
            if (stats == null) throw new RuntimeException("null stats");
            return "allocated=" + stats.getAllocated();
        }
        case 15: {
            Stats stats = new Stats();
            net.rim.vm.Memory.getExpensiveTransientStats(stats);
            return "allocated=" + stats.getAllocated();
        }
        case 16: {
            Stats stats = new Stats();
            net.rim.vm.Memory.getExpensivePersistentStats(stats);
            return "allocated=" + stats.getAllocated();
        }
        case 17: {
            Stats stats = new Stats();
            net.rim.vm.Memory.getExpensiveObjectStats(stats);
            return "allocated=" + stats.getAllocated();
        }
        default:
            throw new RuntimeException("unknown check " + id);
        }
    }

    private void check(final CategoryField category, final int id) {
        long started = System.currentTimeMillis();
        String detail;
        boolean ok;
        try {
            detail = runCheck(id);
            ok = true;
            passed++;
        } catch (Throwable error) {
            detail = error.toString();
            ok = false;
        }
        final long elapsed = System.currentTimeMillis() - started;
        completed++;
        final int index = completed;
        final int currentPassed = passed;
        final String safeDetail = clean(detail);
        System.out.println("PROBE|" + (ok ? "PASS" : "FAIL") + "|" + NAMES[id]
                           + "|" + elapsed + "ms|" + safeDetail);
        final boolean result = ok;
        final String displayDetail = detail;
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() {
                category.addResult(index, NAMES[id], result, elapsed, displayDetail);
                progress.setValue(index);
                summary.setText("Running " + index + "/" + TOTAL
                                + "  |  passed " + currentPassed);
            }
        });
    }

    private static String clean(String text) {
        StringBuffer out = new StringBuffer(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            out.append(c == '|' || c == '\n' || c == '\r' ? '/' : c);
        }
        return out.toString();
    }
}
