package org.reminstant.crypto;

@FunctionalInterface
public interface CryptoOperation {

  byte[] apply(byte[] data, byte[] key);
}
