package org.reminstant.crypto;

public interface SymmetricCryptoSystem {

  byte[] encrypt(byte[] data);

  byte[] decrypt(byte[] data);

  int getBlockByteSize();
}
