package org.reminstant.crypto.context;

import org.reminstant.crypto.Bits;
import org.reminstant.crypto.exception.IllegalRandomDelta;
import org.reminstant.crypto.SymmetricCryptoSystem;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.ExecutorService;

public class SymmetricContextRD extends AbstractSymmetricContext {

  private final byte[] initVector;
  private final BigInteger counterMask;
  private final BigInteger delta;

  public SymmetricContextRD(SymmetricCryptoSystem cryptoSystem, Padding paddingMode,
                             byte[] initVector, BigInteger delta) {
    this(cryptoSystem, paddingMode, initVector, delta, DEFAULT_EXECUTOR);
  }

  public SymmetricContextRD(SymmetricCryptoSystem cryptoSystem, Padding paddingMode,
                             byte[] initVector, BigInteger delta, ExecutorService executor) {
    super(cryptoSystem, paddingMode, executor);
    validateInitialVector(initVector);
    Objects.requireNonNull(delta, "delta cannot be null");

    this.initVector = initVector;

    byte[] maskSource = new byte[blockByteSize];
    Arrays.fill(maskSource, (byte) 0xFF);
    this.counterMask = new BigInteger(1, maskSource);

    if (delta.compareTo(BigInteger.ZERO) <= 0) {
      throw new IllegalRandomDelta("delta must be positive");
    }
    if (delta.and(counterMask).equals(BigInteger.ZERO)) {
      throw new IllegalRandomDelta("delta has no significant bits for algorithm block");
    }
    
    this.delta = delta;
  }

  @Override
  protected void encrypt(DataReader messageReader, DataWriter cipherWriter,
                         long blockCount, CryptoProgress<?> progress) {
    BigInteger counter = new BigInteger(1, initVector);
    operateParallel(i -> {
      byte[] msg = messageReader.readBlock(i);
      byte[] tmp = counter
          .add(BigInteger.valueOf(i).multiply(delta))
          .and(counterMask)
          .toByteArray();

      if (tmp.length != blockByteSize) {
        byte[] tmp2 = new byte[blockByteSize];
        int srcPos = Math.max(tmp.length - blockByteSize, 0);
        int destPos = Math.max(blockByteSize - tmp.length, 0);
        int length = blockByteSize - destPos;
        System.arraycopy(tmp, srcPos, tmp2, destPos, length); // TODO: perhaps virtual threads do not like native code
        tmp = tmp2;
      }

      byte[] cipher = Bits.xor(msg, cryptoSystem.encrypt(tmp));
      cipherWriter.writeBlock(i, cipher);
      incrementProgressIfPresent(progress);
    }, blockCount);
  }

  @Override
  protected void decrypt(DataReader cipherReader, DataWriter messageWriter,
                         long blockCount, CryptoProgress<?> progress) {
    encrypt(cipherReader, messageWriter, blockCount, progress);
  }
}
