package org.reminstant.crypto.symmetric;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.reminstant.crypto.CryptoOperation;
import org.reminstant.crypto.SymmetricEncryptor;

import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class FeistelNetworkTest {

  CryptoOperation feistelFunction = (data, key) -> {
    byte[] res = new byte[data.length];
    IntStream.range(0, data.length).forEach(i -> res[i] = (byte) (data[i] ^ key[i]));
    return res;
  };

  @Test
  void testFeistelNetworkEncryption() {
    // SETUP
    byte[][] roundKeys = {
        { (byte) 0x58, (byte) 0xE2 },
        { (byte) 0x42, (byte) 0xE6 },
    };
    byte[] message = {
        (byte) 0x54, (byte) 0x76, (byte) 0x65, (byte) 0x4B
    };
    byte[] expectedCipherText = {
        (byte) 0x4E, (byte) 0x72, (byte) 0x69, (byte) 0xDF
    };

    // EXECUTION
    SymmetricEncryptor feistelNetwork = new FeistelNetwork(
        key -> roundKeys, feistelFunction, 4, null) {};

    byte[] actualCipherText = feistelNetwork.encrypt(message);

    // ASSERTION
    assertThat(actualCipherText)
        .isEqualTo(expectedCipherText);
  }

  @Test
  void testFeistelNetworkDecryption() {
    // SETUP
    byte[][] roundKeys = {
        { (byte) 0x58, (byte) 0xE2 },
        { (byte) 0x42, (byte) 0xE6 },
    };
    byte[] cipherText = {
        (byte) 0x4E, (byte) 0x72, (byte) 0x69, (byte) 0xDF
    };
    byte[] expectedMessage = {
        (byte) 0x54, (byte) 0x76, (byte) 0x65, (byte) 0x4B
    };

    // EXECUTION
    SymmetricEncryptor feistelNetwork = new FeistelNetwork(
        key -> roundKeys, feistelFunction, 4, null) {};

    byte[] decryptedMessage = feistelNetwork.decrypt(cipherText);

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testFeistelNetworkCycle() {
    // SETUP
    byte[][] roundKeys = {
        { (byte) 0x58, (byte) 0xE2 },
        { (byte) 0x42, (byte) 0xE6 },
        { (byte) 0x99, (byte) 0x26 },
        { (byte) 0x44, (byte) 0xA4 },
        { (byte) 0xFD, (byte) 0x50 },
        { (byte) 0xDA, (byte) 0xAE },
        { (byte) 0x75, (byte) 0x00 },
        { (byte) 0x8D, (byte) 0xFB },
    };

    byte[] message = {
        (byte) 0x18, (byte) 0x7C, (byte) 0xAF, (byte) 0x99
    };

    // EXECUTION
    SymmetricEncryptor feistelNetwork = new FeistelNetwork(
        key -> roundKeys, feistelFunction, 4, null) {};

    byte[] decryptedMessage = feistelNetwork.decrypt(feistelNetwork.encrypt(message));

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(message);
  }
}
