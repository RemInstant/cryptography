package org.reminstant.crypto.symmetric;

import org.reminstant.crypto.Bits;
import org.reminstant.crypto.CryptoOperation;
import org.reminstant.crypto.KeyScheduler;
import org.reminstant.crypto.SymmetricCryptoSystem;

import java.util.Arrays;
import java.util.Objects;
import java.util.function.IntUnaryOperator;

public abstract class FeistelNetwork implements SymmetricCryptoSystem {

  private final CryptoOperation roundFunction;
  private final int blockByteSize;
  private final byte[][] roundKeys;

  private final int[] extractLeftPartRule;
  private final int[] extractRightPartRule;

  protected FeistelNetwork(KeyScheduler keyScheduler, CryptoOperation roundFunction,
                           int blockByteSize, byte[] key) {
    Objects.requireNonNull(keyScheduler, "keyScheduler cannot be null");
    Objects.requireNonNull(roundFunction, "roundFunction cannot be null");
    if (blockByteSize % 2 == 1) {
      throw new IllegalArgumentException("Feistel network handles blocks of even byte length");
    }

    this.roundFunction = roundFunction;
    this.blockByteSize = blockByteSize;
    this.roundKeys = keyScheduler.schedule(key);
    this.extractLeftPartRule = new int[blockByteSize / 2];
    this.extractRightPartRule = new int[blockByteSize / 2];

    for (int i = 0; i < blockByteSize / 2; ++i) {
      extractLeftPartRule[i] = i;
      extractRightPartRule[i] = blockByteSize / 2 + i;
    }
  }

  @Override
  public final byte[] encrypt(byte[] data) {
    byte[] res = Arrays.copyOf(data, data.length);
    executeBeforeNetwork(res, true);
    executeNetwork(res, IntUnaryOperator.identity());
    executeAfterNetwork(res, true);
    return res;
  }

  @Override
  public final byte[] decrypt(byte[] data) {
    byte[] res = Arrays.copyOf(data, data.length);
    executeBeforeNetwork(res, false);
    executeNetwork(res, i -> roundKeys.length - 1 - i);
    executeAfterNetwork(res, false);
    return res;
  }

  @Override
  public final int getBlockByteSize() {
    return blockByteSize;
  }

  protected void executeBeforeNetwork(byte[] data, boolean isEncryption) {
    // Override in subclasses
  }

  protected void executeAfterNetwork(byte[] data, boolean isEncryption) {
    // Override in subclasses
  }


  private void executeNetwork(byte[] data, IntUnaryOperator keyIndexSelector) {
    if (data.length != blockByteSize) {
      throw new IllegalArgumentException(
          String.format("This Feistel network instance handles blocks of %s byte-size", blockByteSize));
    }

    byte[] leftPart = Bits.permuteBytes(data, extractLeftPartRule);
    byte[] rightPart = Bits.permuteBytes(data, extractRightPartRule);

    for (int i = 0; i < roundKeys.length; ++i) {
      int keyIndex = keyIndexSelector.applyAsInt(i);
      byte[] functionValue = roundFunction.apply(rightPart, roundKeys[keyIndex]);
      byte[] tmp = leftPart;
      leftPart = rightPart;
      rightPart = Bits.xor(tmp, functionValue);
    }

    System.arraycopy(Bits.merge(rightPart, leftPart), 0, data, 0, data.length);
  }
}
