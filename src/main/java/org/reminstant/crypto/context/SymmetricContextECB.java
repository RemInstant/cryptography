package org.reminstant.crypto.context;

import org.reminstant.crypto.SymmetricCryptoSystem;

import java.util.concurrent.ExecutorService;

public class SymmetricContextECB extends AbstractSymmetricContext {

  public SymmetricContextECB(SymmetricCryptoSystem cryptoSystem, Padding paddingMode) {
    super(cryptoSystem, paddingMode);
  }

  public SymmetricContextECB(SymmetricCryptoSystem cryptoSystem, Padding paddingMode, ExecutorService executor) {
    super(cryptoSystem, paddingMode, executor);
  }

  @Override
  protected void encrypt(DataReader messageReader, DataWriter cipherWriter,
                         long blockCount, CryptoProgress<?> progress) {
    operateParallel(i -> {
      cipherWriter.writeBlock(i, cryptoSystem.encrypt(messageReader.readBlock(i)));
      incrementProgressIfPresent(progress);
    }, blockCount);
  }

  @Override
  protected void decrypt(DataReader cipherReader, DataWriter messageWriter,
                         long blockCount, CryptoProgress<?> progress) {
    operateParallel(i -> {
      messageWriter.writeBlock(i, cryptoSystem.decrypt(cipherReader.readBlock(i)));
      incrementProgressIfPresent(progress);
    }, blockCount);
  }
}
