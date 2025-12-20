package org.reminstant.crypto;

@FunctionalInterface
public interface KeyScheduler {

  byte[][] schedule(byte[] key);
}
