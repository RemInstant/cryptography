package org.reminstant.crypto.symmetric;

import org.junit.jupiter.api.Test;
import org.reminstant.crypto.SymmetricEncryptor;
import org.reminstant.crypto.context.*;
import org.reminstant.crypto.symmetric.provider.EncryptDESDataProvider;

import java.io.IOException;
import java.math.BigInteger;

import static org.assertj.core.api.Assertions.assertThat;

class DESContextTest extends AbstractContextTest {

  private static final String TEST_DIRECTORY = "src/test/resources/DESContextTest";

  DESContextTest() {
    super(new EncryptDESDataProvider());
  }

  @Override
  protected String getTestDirectory() {
    return TEST_DIRECTORY;
  }

  @Override
  protected SymmetricEncryptor getEncryptor(Object key) {
    if (key instanceof byte[] validKey) {
      return new DES(validKey);
    }
    throw new IllegalArgumentException("Illegal key");
  }

  // region --- SEPARATE ENCRYPTION/DECRYPTION TEST: all modes, no padding ---

  @Test
  void testECBEncryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };
    byte[] expectedCipher = {
        (byte) 0x35, (byte) 0xFE, (byte) 0x36, (byte) 0xD3, (byte) 0xE3, (byte) 0x58, (byte) 0x5D, (byte) 0xEF,
        (byte) 0xBB, (byte) 0x4F, (byte) 0x73, (byte) 0xDF, (byte) 0x81, (byte) 0x7E, (byte) 0xE3, (byte) 0xAD,
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0x25, (byte) 0xB9, (byte) 0x67, (byte) 0xD8, (byte) 0x7A, (byte) 0x97, (byte) 0x00, (byte) 0x30,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.NONE);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testECBDecryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x35, (byte) 0xFE, (byte) 0x36, (byte) 0xD3, (byte) 0xE3, (byte) 0x58, (byte) 0x5D, (byte) 0xEF,
        (byte) 0xBB, (byte) 0x4F, (byte) 0x73, (byte) 0xDF, (byte) 0x81, (byte) 0x7E, (byte) 0xE3, (byte) 0xAD,
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0x25, (byte) 0xB9, (byte) 0x67, (byte) 0xD8, (byte) 0x7A, (byte) 0x97, (byte) 0x00, (byte) 0x30,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.NONE);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testCBCEncryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };
    byte[] expectedCipher = {
        (byte) 0xCE, (byte) 0xDC, (byte) 0xDB, (byte) 0x52, (byte) 0xDF, (byte) 0x16, (byte) 0x22, (byte) 0xAD,
        (byte) 0x60, (byte) 0xB0, (byte) 0x17, (byte) 0xBB, (byte) 0x29, (byte) 0xF9, (byte) 0xFD, (byte) 0xEF,
        (byte) 0x85, (byte) 0xAA, (byte) 0x8A, (byte) 0xD4, (byte) 0x6B, (byte) 0x1B, (byte) 0x15, (byte) 0xA5,
        (byte) 0x34, (byte) 0xFA, (byte) 0x97, (byte) 0x16, (byte) 0xB6, (byte) 0x02, (byte) 0xEB, (byte) 0xC5,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextCBC(encryptor, Padding.NONE, initVector);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testCBCDecryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] cipher = {
        (byte) 0xCE, (byte) 0xDC, (byte) 0xDB, (byte) 0x52, (byte) 0xDF, (byte) 0x16, (byte) 0x22, (byte) 0xAD,
        (byte) 0x60, (byte) 0xB0, (byte) 0x17, (byte) 0xBB, (byte) 0x29, (byte) 0xF9, (byte) 0xFD, (byte) 0xEF,
        (byte) 0x85, (byte) 0xAA, (byte) 0x8A, (byte) 0xD4, (byte) 0x6B, (byte) 0x1B, (byte) 0x15, (byte) 0xA5,
        (byte) 0x34, (byte) 0xFA, (byte) 0x97, (byte) 0x16, (byte) 0xB6, (byte) 0x02, (byte) 0xEB, (byte) 0xC5,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextCBC(encryptor, Padding.NONE, initVector);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testPCBCEncryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };
    byte[] expectedCipher = {
        (byte) 0xCE, (byte) 0xDC, (byte) 0xDB, (byte) 0x52, (byte) 0xDF, (byte) 0x16, (byte) 0x22, (byte) 0xAD,
        (byte) 0xEE, (byte) 0xAE, (byte) 0xAE, (byte) 0x58, (byte) 0xAE, (byte) 0xE9, (byte) 0x9D, (byte) 0x1C,
        (byte) 0x94, (byte) 0x1E, (byte) 0xBD, (byte) 0xFF, (byte) 0x35, (byte) 0xA8, (byte) 0x6C, (byte) 0x7D,
        (byte) 0xB0, (byte) 0x7B, (byte) 0x66, (byte) 0x12, (byte) 0x9E, (byte) 0xCA, (byte) 0x55, (byte) 0xA2,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextPCBC(encryptor, Padding.NONE, initVector);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testPCBCDecryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] cipher = {
        (byte) 0xCE, (byte) 0xDC, (byte) 0xDB, (byte) 0x52, (byte) 0xDF, (byte) 0x16, (byte) 0x22, (byte) 0xAD,
        (byte) 0xEE, (byte) 0xAE, (byte) 0xAE, (byte) 0x58, (byte) 0xAE, (byte) 0xE9, (byte) 0x9D, (byte) 0x1C,
        (byte) 0x94, (byte) 0x1E, (byte) 0xBD, (byte) 0xFF, (byte) 0x35, (byte) 0xA8, (byte) 0x6C, (byte) 0x7D,
        (byte) 0xB0, (byte) 0x7B, (byte) 0x66, (byte) 0x12, (byte) 0x9E, (byte) 0xCA, (byte) 0x55, (byte) 0xA2,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context =  new SymmetricContextPCBC(encryptor, Padding.NONE, initVector);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testCFBEncryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };
    byte[] expectedCipher = {
        (byte) 0x0E, (byte) 0x78, (byte) 0x19, (byte) 0xF1, (byte) 0x55, (byte) 0x96, (byte) 0x44, (byte) 0x6B,
        (byte) 0xB2, (byte) 0xE9, (byte) 0x0D, (byte) 0xE3, (byte) 0x86, (byte) 0xAB, (byte) 0x85, (byte) 0x37,
        (byte) 0x87, (byte) 0x91, (byte) 0xAF, (byte) 0xFF, (byte) 0xD2, (byte) 0x68, (byte) 0x97, (byte) 0x6B,
        (byte) 0x3A, (byte) 0x21, (byte) 0x91, (byte) 0x5D, (byte) 0xBD, (byte) 0x27, (byte) 0x28, (byte) 0x1F,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextCFB(encryptor, Padding.NONE, initVector);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testCFBDecryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] cipher = {
        (byte) 0x0E, (byte) 0x78, (byte) 0x19, (byte) 0xF1, (byte) 0x55, (byte) 0x96, (byte) 0x44, (byte) 0x6B,
        (byte) 0xB2, (byte) 0xE9, (byte) 0x0D, (byte) 0xE3, (byte) 0x86, (byte) 0xAB, (byte) 0x85, (byte) 0x37,
        (byte) 0x87, (byte) 0x91, (byte) 0xAF, (byte) 0xFF, (byte) 0xD2, (byte) 0x68, (byte) 0x97, (byte) 0x6B,
        (byte) 0x3A, (byte) 0x21, (byte) 0x91, (byte) 0x5D, (byte) 0xBD, (byte) 0x27, (byte) 0x28, (byte) 0x1F,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextCFB(encryptor, Padding.NONE, initVector);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testOFBEncryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };
    byte[] expectedCipher = {
        (byte) 0x0E, (byte) 0x78, (byte) 0x19, (byte) 0xF1, (byte) 0x55, (byte) 0x96, (byte) 0x44, (byte) 0x6B,
        (byte) 0x88, (byte) 0xF4, (byte) 0x43, (byte) 0x84, (byte) 0xCD, (byte) 0x28, (byte) 0x4F, (byte) 0x53,
        (byte) 0xCD, (byte) 0xAB, (byte) 0x87, (byte) 0xDD, (byte) 0xE2, (byte) 0xFF, (byte) 0xB0, (byte) 0x8D,
        (byte) 0xDA, (byte) 0xA5, (byte) 0x34, (byte) 0x8C, (byte) 0x3B, (byte) 0xAB, (byte) 0x21, (byte) 0xBC,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextOFB(encryptor, Padding.NONE, initVector);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testOFBDecryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] cipher = {
        (byte) 0x0E, (byte) 0x78, (byte) 0x19, (byte) 0xF1, (byte) 0x55, (byte) 0x96, (byte) 0x44, (byte) 0x6B,
        (byte) 0x88, (byte) 0xF4, (byte) 0x43, (byte) 0x84, (byte) 0xCD, (byte) 0x28, (byte) 0x4F, (byte) 0x53,
        (byte) 0xCD, (byte) 0xAB, (byte) 0x87, (byte) 0xDD, (byte) 0xE2, (byte) 0xFF, (byte) 0xB0, (byte) 0x8D,
        (byte) 0xDA, (byte) 0xA5, (byte) 0x34, (byte) 0x8C, (byte) 0x3B, (byte) 0xAB, (byte) 0x21, (byte) 0xBC,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextOFB(encryptor, Padding.NONE, initVector);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testCTREncryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };
    byte[] expectedCipher = {
        (byte) 0x0E, (byte) 0x78, (byte) 0x19, (byte) 0xF1, (byte) 0x55, (byte) 0x96, (byte) 0x44, (byte) 0x6B,
        (byte) 0x27, (byte) 0x96, (byte) 0xB8, (byte) 0x03, (byte) 0x4A, (byte) 0x46, (byte) 0xC6, (byte) 0x01,
        (byte) 0xA6, (byte) 0x03, (byte) 0x41, (byte) 0xB7, (byte) 0x5E, (byte) 0x47, (byte) 0xA4, (byte) 0xD5,
        (byte) 0xA1, (byte) 0x1E, (byte) 0x44, (byte) 0x5D, (byte) 0x96, (byte) 0xE3, (byte) 0xF4, (byte) 0x47,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextCTR(encryptor, Padding.NONE, initVector);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testCTRDecryptionWithoutPadding() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] cipher = {
        (byte) 0x0E, (byte) 0x78, (byte) 0x19, (byte) 0xF1, (byte) 0x55, (byte) 0x96, (byte) 0x44, (byte) 0x6B,
        (byte) 0x27, (byte) 0x96, (byte) 0xB8, (byte) 0x03, (byte) 0x4A, (byte) 0x46, (byte) 0xC6, (byte) 0x01,
        (byte) 0xA6, (byte) 0x03, (byte) 0x41, (byte) 0xB7, (byte) 0x5E, (byte) 0x47, (byte) 0xA4, (byte) 0xD5,
        (byte) 0xA1, (byte) 0x1E, (byte) 0x44, (byte) 0x5D, (byte) 0x96, (byte) 0xE3, (byte) 0xF4, (byte) 0x47,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextCTR(encryptor, Padding.NONE, initVector);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testRDEncryptionWithoutPadding() {
    // SETUP
    BigInteger delta = new BigInteger("89ED605002AA5152", 16);

    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };
    byte[] expectedCipher = {
        (byte) 0x0E, (byte) 0x78, (byte) 0x19, (byte) 0xF1, (byte) 0x55, (byte) 0x96, (byte) 0x44, (byte) 0x6B,
        (byte) 0xC3, (byte) 0xE4, (byte) 0x2B, (byte) 0xE9, (byte) 0xC8, (byte) 0x9D, (byte) 0x7A, (byte) 0xAA,
        (byte) 0xBE, (byte) 0x23, (byte) 0x9F, (byte) 0x60, (byte) 0x89, (byte) 0x07, (byte) 0xC1, (byte) 0x3D,
        (byte) 0xB6, (byte) 0x4A, (byte) 0xF3, (byte) 0x1A, (byte) 0x4E, (byte) 0xCF, (byte) 0xBD, (byte) 0xD3,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextRD(encryptor, Padding.NONE,initVector, delta);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testRDDecryptionWithoutPadding() {
    // SETUP
    BigInteger delta = new BigInteger("89ED605002AA5152", 16);

    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] initVector = {
        (byte) 0x40, (byte) 0x32, (byte) 0xAD, (byte) 0x25, (byte) 0xA0, (byte) 0xEA, (byte) 0x0C, (byte) 0x8B,
    };
    byte[] cipher = {
        (byte) 0x0E, (byte) 0x78, (byte) 0x19, (byte) 0xF1, (byte) 0x55, (byte) 0x96, (byte) 0x44, (byte) 0x6B,
        (byte) 0xC3, (byte) 0xE4, (byte) 0x2B, (byte) 0xE9, (byte) 0xC8, (byte) 0x9D, (byte) 0x7A, (byte) 0xAA,
        (byte) 0xBE, (byte) 0x23, (byte) 0x9F, (byte) 0x60, (byte) 0x89, (byte) 0x07, (byte) 0xC1, (byte) 0x3D,
        (byte) 0xB6, (byte) 0x4A, (byte) 0xF3, (byte) 0x1A, (byte) 0x4E, (byte) 0xCF, (byte) 0xBD, (byte) 0xD3,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3, (byte) 0xD5,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextRD(encryptor, Padding.NONE, initVector, delta);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  // endregion --- SEPARATE ENCRYPTION/DECRYPTION TEST: all modes, no padding ---

  // region --- SEPARATE ENCRYPTION/DECRYPTION TEST: ECB mode, all paddings ---

  @Test
  void testZerosOneBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xB8, (byte) 0xA5, (byte) 0xA6, (byte) 0x83, (byte) 0x17, (byte) 0xFC, (byte) 0x50, (byte) 0xC6,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testZerosOneBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xB8, (byte) 0xA5, (byte) 0xA6, (byte) 0x83, (byte) 0x17, (byte) 0xFC, (byte) 0x50, (byte) 0xC6,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testZerosSevenBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xC6, (byte) 0x39, (byte) 0x2F, (byte) 0x5D, (byte) 0x8D, (byte) 0x41, (byte) 0xA0, (byte) 0x67,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testZerosSevenBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xC6, (byte) 0x39, (byte) 0x2F, (byte) 0x5D, (byte) 0x8D, (byte) 0x41, (byte) 0xA0, (byte) 0x67,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testZerosEightBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0x7E, (byte) 0x95, (byte) 0xE8, (byte) 0x3E, (byte) 0x96, (byte) 0x17, (byte) 0x42, (byte) 0x21,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testZerosEightBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0x7E, (byte) 0x95, (byte) 0xE8, (byte) 0x3E, (byte) 0x96, (byte) 0x17, (byte) 0x42, (byte) 0x21,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testZerosPaddingLineAffectionWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x95, (byte) 0xE8, (byte) 0x3E, (byte) 0x96, (byte) 0x17, (byte) 0x42, (byte) 0x21,
        (byte) 0xC6, (byte) 0x39, (byte) 0x2F, (byte) 0x5D, (byte) 0x8D, (byte) 0x41, (byte) 0xA0, (byte) 0x67,
    };
    byte[] expectedMessage = {
        (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
        (byte) 0x11,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testZerosPaddingFailureWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x00, (byte) 0x00, (byte) 0x00
    };
    byte[] expectedDecryptedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] actualDecryptedMessage = context.decrypt(context.encrypt(message));

    // ASSERTION
    assertThat(actualDecryptedMessage)
        .isEqualTo(expectedDecryptedMessage);
  }


  @Test
  void testANSIX923sOneBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xE0, (byte) 0x6E, (byte) 0x53, (byte) 0x07, (byte) 0x48, (byte) 0x36, (byte) 0x9E, (byte) 0xCF,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ANSI_X923);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testANSIX923sOneBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xE0, (byte) 0x6E, (byte) 0x53, (byte) 0x07, (byte) 0x48, (byte) 0x36, (byte) 0x9E, (byte) 0xCF,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ANSI_X923);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testANSIX923SevenBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xD4, (byte) 0x18, (byte) 0xFB, (byte) 0xB1, (byte) 0x18, (byte) 0x83, (byte) 0x4B, (byte) 0x92,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ANSI_X923);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testANSIX923SevenBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xD4, (byte) 0x18, (byte) 0xFB, (byte) 0xB1, (byte) 0x18, (byte) 0x83, (byte) 0x4B, (byte) 0x92,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ANSI_X923);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testANSIX923EightBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xCF, (byte) 0x1F, (byte) 0x55, (byte) 0xAF, (byte) 0xD6, (byte) 0x88, (byte) 0x89, (byte) 0x02,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ANSI_X923);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testANSIX923EightBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xCF, (byte) 0x1F, (byte) 0x55, (byte) 0xAF, (byte) 0xD6, (byte) 0x88, (byte) 0x89, (byte) 0x02,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ANSI_X923);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testANSIX923PaddingLineAffectionWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0xED, (byte) 0x67, (byte) 0x80, (byte) 0xBF, (byte) 0x28, (byte) 0x84, (byte) 0x34, (byte) 0xFF,
        (byte) 0xD4, (byte) 0x18, (byte) 0xFB, (byte) 0xB1, (byte) 0x18, (byte) 0x83, (byte) 0x4B, (byte) 0x92,
    };
    byte[] expectedMessage = {
        (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x05,
        (byte) 0x11,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ANSI_X923);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }


  @Test
  void testPKCS7OneBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xE0, (byte) 0x6E, (byte) 0x53, (byte) 0x07, (byte) 0x48, (byte) 0x36, (byte) 0x9E, (byte) 0xCF,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.PKCS7);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testPKCS7OneBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xE0, (byte) 0x6E, (byte) 0x53, (byte) 0x07, (byte) 0x48, (byte) 0x36, (byte) 0x9E, (byte) 0xCF,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.PKCS7);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testPKCS7SevenBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xF3, (byte) 0x4D, (byte) 0x4E, (byte) 0xFA, (byte) 0x06, (byte) 0xFF, (byte) 0xF1, (byte) 0x5C,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.PKCS7);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testPKCS7SevenBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xF3, (byte) 0x4D, (byte) 0x4E, (byte) 0xFA, (byte) 0x06, (byte) 0xFF, (byte) 0xF1, (byte) 0x5C,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.PKCS7);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testPKCS7EightBytePaddingWithECBEncryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
    };
    byte[] expectedCipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xB6, (byte) 0xD8, (byte) 0x28, (byte) 0x59, (byte) 0xBE, (byte) 0x26, (byte) 0x78, (byte) 0xA7,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.PKCS7);

    byte[] actualCipher = context.encrypt(message);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testPKCS7EightBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xB6, (byte) 0xD8, (byte) 0x28, (byte) 0x59, (byte) 0xBE, (byte) 0x26, (byte) 0x78, (byte) 0xA7,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.PKCS7);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testPKCS7PaddingLineAffectionWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x6A, (byte) 0xB9, (byte) 0x6A, (byte) 0xAA, (byte) 0xEA, (byte) 0x35, (byte) 0xBA, (byte) 0xF5,
        (byte) 0xF3, (byte) 0x4D, (byte) 0x4E, (byte) 0xFA, (byte) 0x06, (byte) 0xFF, (byte) 0xF1, (byte) 0x5C,
    };
    byte[] expectedMessage = {
        (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x05,
        (byte) 0x11,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.PKCS7);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }


  @Test
  void testISO10126OneBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xE0, (byte) 0x6E, (byte) 0x53, (byte) 0x07, (byte) 0x48, (byte) 0x36, (byte) 0x9E, (byte) 0xCF,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11, (byte) 0x8B, (byte) 0x12, (byte) 0x0B, (byte) 0x12, (byte) 0x80, (byte) 0xF3,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ISO_10126);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testISO10126SevenBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = { // cipher of random
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0x90, (byte) 0xAD, (byte) 0x96, (byte) 0x56, (byte) 0x8F, (byte) 0x58, (byte) 0x71, (byte) 0xA1,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
        (byte) 0x11,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ISO_10126);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testISO10126EightBytePaddingWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = { // cipher of random
        (byte) 0x7E, (byte) 0x15, (byte) 0x37, (byte) 0x6B, (byte) 0x30, (byte) 0xBC, (byte) 0x33, (byte) 0x88,
        (byte) 0xA8, (byte) 0x7B, (byte) 0x8F, (byte) 0xDC, (byte) 0xD0, (byte) 0x95, (byte) 0x6C, (byte) 0x1F,
    };
    byte[] expectedMessage = {
        (byte) 0xAD, (byte) 0x5B, (byte) 0x20, (byte) 0x0E, (byte) 0xC8, (byte) 0x96, (byte) 0x6D, (byte) 0xD0,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ISO_10126);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testISO10126PaddingLineAffectionWithECBDecryption() {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = { // cipher of random
        (byte) 0x6A, (byte) 0xB9, (byte) 0x6A, (byte) 0xAA, (byte) 0xEA, (byte) 0x35, (byte) 0xBA, (byte) 0xF5,
        (byte) 0x90, (byte) 0xAD, (byte) 0x96, (byte) 0x56, (byte) 0x8F, (byte) 0x58, (byte) 0x71, (byte) 0xA1,
    };
    byte[] expectedMessage = {
        (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x06, (byte) 0x05,
        (byte) 0x11,
    };

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.ISO_10126);

    byte[] actualMessage = context.decrypt(cipher);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  // endregion --- SEPARATE ENCRYPTION/DECRYPTION TEST: ECB mode, all paddings ---

  // region --- SEPARATE ENCRYPTION/DECRYPTION TEST: files ---

  @Test
  void testFileReadEncryptionWithECB() throws IOException {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
    };
    byte[] expectedCipher = {
        (byte) 0x35, (byte) 0xFE, (byte) 0x36, (byte) 0xD3, (byte) 0xE3, (byte) 0x58, (byte) 0x5D, (byte) 0xEF,
        (byte) 0xBB, (byte) 0x4F, (byte) 0x73, (byte) 0xDF, (byte) 0x81, (byte) 0x7E, (byte) 0xE3, (byte) 0xAD,
    };

    String in = TEST_DIRECTORY + "/wEncTestIn";
    writeToFile(in, message);

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.NONE);

    byte[] actualCipher = context.encrypt(in);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testFileWriteEncryptionWithECB() throws IOException {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
    };
    byte[] expectedCipher = {
        (byte) 0x35, (byte) 0xFE, (byte) 0x36, (byte) 0xD3, (byte) 0xE3, (byte) 0x58, (byte) 0x5D, (byte) 0xEF,
        (byte) 0xBB, (byte) 0x4F, (byte) 0x73, (byte) 0xDF, (byte) 0x81, (byte) 0x7E, (byte) 0xE3, (byte) 0xAD,
    };

    String out = TEST_DIRECTORY + "/wEncTestOut";

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.NONE);

    context.encrypt(message, out);
    byte[] actualCipher = readFromFile(out);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testFileReadWriteEncryptionWithECB() throws IOException {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] message = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
    };
    byte[] expectedCipher = {
        (byte) 0x35, (byte) 0xFE, (byte) 0x36, (byte) 0xD3, (byte) 0xE3, (byte) 0x58, (byte) 0x5D, (byte) 0xEF,
        (byte) 0xBB, (byte) 0x4F, (byte) 0x73, (byte) 0xDF, (byte) 0x81, (byte) 0x7E, (byte) 0xE3, (byte) 0xAD,
    };

    String in = TEST_DIRECTORY + "/rwEncTestIn";
    String out = TEST_DIRECTORY + "/rwEncTestOut";
    writeToFile(in, message);

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.NONE);

    context.encrypt(in, out);
    byte[] actualCipher = readFromFile(out);

    // ASSERTION
    assertThat(actualCipher)
        .isEqualTo(expectedCipher);
  }

  @Test
  void testFileReadDecryptionWithECB() throws IOException {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x35, (byte) 0xFE, (byte) 0x36, (byte) 0xD3, (byte) 0xE3, (byte) 0x58, (byte) 0x5D, (byte) 0xEF,
        (byte) 0xBB, (byte) 0x4F, (byte) 0x73, (byte) 0xDF, (byte) 0x81, (byte) 0x7E, (byte) 0xE3, (byte) 0xAD,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
    };

    String in = TEST_DIRECTORY + "/wDecTestIn";
    writeToFile(in, cipher);

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.NONE);

    byte[] actualMessage = context.decrypt(in);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testFileWriteDecryptionWithECB() throws IOException {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x35, (byte) 0xFE, (byte) 0x36, (byte) 0xD3, (byte) 0xE3, (byte) 0x58, (byte) 0x5D, (byte) 0xEF,
        (byte) 0xBB, (byte) 0x4F, (byte) 0x73, (byte) 0xDF, (byte) 0x81, (byte) 0x7E, (byte) 0xE3, (byte) 0xAD,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
    };

    String out = TEST_DIRECTORY + "/wDecTestOut";

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.NONE);

    context.decrypt(cipher, out);
    byte[] actualMessage = readFromFile(out);

        // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  @Test
  void testFileReadWriteDecryptionWithECB() throws IOException {
    // SETUP
    byte[] key = { // 64-bit version: 39C3BB89D5E167D3
        (byte) 0x39, (byte) 0x86, (byte) 0xEC, (byte) 0x4D, (byte) 0x5C, (byte) 0x19, (byte) 0xE9
    };
    byte[] cipher = {
        (byte) 0x35, (byte) 0xFE, (byte) 0x36, (byte) 0xD3, (byte) 0xE3, (byte) 0x58, (byte) 0x5D, (byte) 0xEF,
        (byte) 0xBB, (byte) 0x4F, (byte) 0x73, (byte) 0xDF, (byte) 0x81, (byte) 0x7E, (byte) 0xE3, (byte) 0xAD,
    };
    byte[] expectedMessage = {
        (byte) 0x1A, (byte) 0xFC, (byte) 0x29, (byte) 0x57, (byte) 0x42, (byte) 0xCA, (byte) 0x50, (byte) 0x88,
        (byte) 0x40, (byte) 0xA4, (byte) 0xAA, (byte) 0xFA, (byte) 0x19, (byte) 0x8D, (byte) 0x7E, (byte) 0xAC,
    };

    String in = TEST_DIRECTORY + "/wDecTestIn";
    String out = TEST_DIRECTORY + "/wDecTestOut";
    writeToFile(in, cipher);

    // EXECUTION
    var encryptor = new DES(key);
    var context = new SymmetricContextECB(encryptor, Padding.NONE);

    context.decrypt(in, out);
    byte[] actualMessage = readFromFile(out);

    // ASSERTION
    assertThat(actualMessage)
        .isEqualTo(expectedMessage);
  }

  // endregion --- SEPARATE ENCRYPTION/DECRYPTION TEST: files ---

}