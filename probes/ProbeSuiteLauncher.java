import javax.microedition.midlet.MIDlet;

public final class ProbeSuiteLauncher extends MIDlet {
    private boolean launched;

    public void startApp() {
        if (launched) return;
        launched = true;
        ProbeSuite.main(null);
    }

    public void pauseApp() { }

    public void destroyApp(boolean unconditional) { }
}
