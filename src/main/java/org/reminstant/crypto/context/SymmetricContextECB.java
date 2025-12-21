package org.reminstant.crypto.context;

import org.reminstant.crypto.SymmetricEncryptor;

import java.util.concurrent.ExecutorService;

public class SymmetricContextECB extends AbstractSymmetricContext {

  public SymmetricContextECB(SymmetricEncryptor encryptor, Padding paddingMode) {
    super(encryptor, paddingMode);
  }

  public SymmetricContextECB(SymmetricEncryptor encryptor, Padding paddingMode, ExecutorService executor) {
    super(encryptor, paddingMode, executor);
  }

  @Override
  protected void encrypt(DataReader messageReader, DataWriter cipherWriter,
                         long blockCount, CryptoProgress<?> progress) {
    operateParallel(i -> {
      cipherWriter.writeBlock(i, encryptor.encrypt(messageReader.readBlock(i)));
      incrementProgressIfPresent(progress);
    }, blockCount);
  }

  @Override
  protected void decrypt(DataReader cipherReader, DataWriter messageWriter,
                         long blockCount, CryptoProgress<?> progress) {
    operateParallel(i -> {
      messageWriter.writeBlock(i, encryptor.decrypt(cipherReader.readBlock(i)));
      incrementProgressIfPresent(progress);
    }, blockCount);
  }
}
