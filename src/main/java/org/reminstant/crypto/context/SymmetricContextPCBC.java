package org.reminstant.crypto.context;

import org.reminstant.crypto.Bits;
import org.reminstant.crypto.SymmetricCryptoSystem;

import java.util.concurrent.ExecutorService;

public class SymmetricContextPCBC extends AbstractSymmetricContext {

  private final byte[] initVector;

  public SymmetricContextPCBC(SymmetricCryptoSystem cryptoSystem, Padding paddingMode, byte[] initVector) {
    this(cryptoSystem, paddingMode, initVector, DEFAULT_EXECUTOR);
  }

  public SymmetricContextPCBC(SymmetricCryptoSystem cryptoSystem, Padding paddingMode,
                             byte[] initVector, ExecutorService executor) {
    super(cryptoSystem, paddingMode, executor);
    validateInitialVector(initVector);

    this.initVector = initVector;
  }

  @Override
  protected void encrypt(DataReader messageReader, DataWriter cipherWriter,
                         long blockCount, CryptoProgress<?> progress) {
    byte[] prevCipher = initVector;
    byte[] prevMsg = new byte[blockByteSize];
    for (long i = 0; i < blockCount; ++i) {
      byte[] msg = messageReader.readBlock(i);
      byte[] cipher = cryptoSystem.encrypt(Bits.xor(msg, Bits.xor(prevMsg, prevCipher)));
      cipherWriter.writeBlock(i, cipher);
      prevMsg = msg;
      prevCipher = cipher;
      incrementProgressIfPresent(progress);
    }
  }

  @Override
  protected void decrypt(DataReader cipherReader, DataWriter messageWriter,
                         long blockCount, CryptoProgress<?> progress) {
    byte[] prevCipher = initVector;
    byte[] prevMsg = new byte[blockByteSize];
    for (long i = 0; i < blockCount; ++i) {
      byte[] cipher = cipherReader.readBlock(i);
      byte[] msg = Bits.xor(cryptoSystem.decrypt(cipher), Bits.xor(prevCipher, prevMsg));
      messageWriter.writeBlock(i, msg);
      prevMsg = msg;
      prevCipher = cipher;
      incrementProgressIfPresent(progress);
    }
  }
}
