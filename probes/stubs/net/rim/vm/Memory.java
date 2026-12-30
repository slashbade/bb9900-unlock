package net.rim.vm;

public final class Memory {
    public static native void getExpensiveTransientStats(MemStats stats);
    public static native void getExpensivePersistentStats(MemStats stats);
    public static native void getExpensiveObjectStats(MemStats stats);
}
