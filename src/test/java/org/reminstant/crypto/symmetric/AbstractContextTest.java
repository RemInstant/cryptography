package org.reminstant.crypto.symmetric;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.reminstant.crypto.SymmetricEncryptor;
import org.reminstant.crypto.context.*;
import org.reminstant.crypto.symmetric.provider.EncryptDataProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
public abstract class AbstractContextTest {

  private static final Logger log = LoggerFactory.getLogger(AbstractContextTest.class);

  protected static final String TEST_SOURCE_DIRECTORY = "src/test/resources/ContextTestData";

  protected final EncryptDataProvider encryptDataProvider;

  protected AbstractContextTest(EncryptDataProvider encryptDataProvider) {
    this.encryptDataProvider = encryptDataProvider;
  }

  // region --- FOR SUBCLASS OVERRIDING ---

  protected abstract String getTestDirectory();

  protected abstract SymmetricEncryptor getEncryptor(Object key);

  // endregion --- FOR SUBCLASS OVERRIDING ---

  // region --- TEST CONFIG ---

  @BeforeAll
  void initTestClass() throws IOException {
    Path testSourcePath = Path.of(TEST_SOURCE_DIRECTORY);
    Path testPath = Path.of(getTestDirectory());

    if (!Files.exists(testSourcePath)) {
      Files.createDirectory(testSourcePath);
    }

    try (Stream<Path> paths = Files.list(testSourcePath)) {
      if (paths.findAny().isEmpty()) {
        log.warn("The test source directory is empty!");
      }
    }

    if (Files.exists(testPath)) {
      Files.walkFileTree(testPath, new FileDeleteVisitor());
    }
    Files.walkFileTree(testSourcePath, new FileCopyVisitor(testSourcePath, testPath));
  }

  @AfterAll
  void finishTestClass() throws IOException {
    Path testPath = Path.of(getTestDirectory());

    if (Files.exists(testPath)) {
      Files.walkFileTree(testPath, new FileDeleteVisitor());
    }
  }

  // endregion --- TEST CONFIG ---

  // region --- ENCRYPTION/DECRYPTION CYCLE TEST: all modes, in-memory ---

  @ParameterizedTest
  @MethodSource("messageKeyProvider")
  void testECBCycle(byte[] message, Object key) {
    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextECB(encryptor, Padding.ZEROS);

    byte[] decryptedMessage = context.decrypt(context.encrypt(message));

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(message);
  }

  @ParameterizedTest
  @MethodSource("messageKeyIVProvider")
  void testCBCCycle(byte[] message, Object key, byte[] initVector) {
    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextCBC(encryptor, Padding.ZEROS, initVector);

    byte[] decryptedMessage = context.decrypt(context.encrypt(message));

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(message);
  }

  @ParameterizedTest
  @MethodSource("messageKeyIVProvider")
  void testPCBCCycle(byte[] message, Object key, byte[] initVector) {
    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextPCBC(encryptor, Padding.ZEROS, initVector);

    byte[] decryptedMessage = context.decrypt(context.encrypt(message));

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(message);
  }

  @ParameterizedTest
  @MethodSource("messageKeyIVProvider")
  void testCFBCycle(byte[] message, Object key, byte[] initVector) {
    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextCFB(encryptor, Padding.ZEROS, initVector);

    byte[] decryptedMessage = context.decrypt(context.encrypt(message));

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(message);
  }

  @ParameterizedTest
  @MethodSource("messageKeyIVProvider")
  void testOFBCycle(byte[] message, Object key, byte[] initVector) {
    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextOFB(encryptor, Padding.ZEROS, initVector);

    byte[] decryptedMessage = context.decrypt(context.encrypt(message));

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(message);
  }

  @ParameterizedTest
  @MethodSource("messageKeyIVProvider")
  void testCTRCycle(byte[] message, Object key, byte[] initVector) {
    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextCTR(encryptor, Padding.ZEROS, initVector);

    byte[] decryptedMessage = context.decrypt(context.encrypt(message));

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(message);
  }

  @ParameterizedTest
  @MethodSource("messageKeyIVDeltaProvider")
  void testRDCycle(byte[] message, Object key, byte[] initVector, BigInteger delta) {
    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextRD(encryptor, Padding.ZEROS, initVector, delta);

    byte[] decryptedMessage = context.decrypt(context.encrypt(message));

    // ASSERTION
    assertThat(decryptedMessage)
        .isEqualTo(message);
  }

  // endregion --- ENCRYPTION/DECRYPTION CYCLE TEST: all modes, in-memory ---

  // region -- ENCRYPTION/DECRYPTION CYCLE TEST: files ---

  @ParameterizedTest
  @MethodSource("keyIVProvider")
  void testTextFileCycle(byte[] key, byte[] initVector) throws IOException {
    // SETUP
    String in = getTestDirectory() + "/b_tree_tests";
    String encOut = getTestDirectory() + "/encryptedBTreeTests";
    String decOut = getTestDirectory() + "/decryptedBTreeTests";

    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextPCBC(encryptor, Padding.PKCS7, initVector);

    context.encrypt(in, encOut);
    context.decrypt(encOut, decOut);

    // ASSERTION
    assertThat(Path.of(decOut))
        .hasSameBinaryContentAs(Path.of(in));
  }

  @ParameterizedTest
  @MethodSource("keyIVProvider")
  void testPictureFileCycle(byte[] key, byte[] initVector) throws IOException {
    // SETUP
    String in = getTestDirectory() + "/picture.jpg";
    String encOut = getTestDirectory() + "/encryptedPicture";
    String decOut = getTestDirectory() + "/decryptedPicture.jpg";

    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextOFB(encryptor, Padding.ANSI_X923, initVector);

    context.encrypt(in, encOut);
    context.decrypt(encOut, decOut);

    // ASSERTION
    assertThat(Path.of(decOut))
        .hasSameBinaryContentAs(Path.of(in));
  }

  @ParameterizedTest
  @MethodSource("keyIVProvider")
  void testEmptyTextFileCycle(byte[] key, byte[] initVector) throws IOException {
    // SETUP
    String in = getTestDirectory() + "/emptyText";
    String encOut = getTestDirectory() + "/encryptedEmptyText";
    String decOut = getTestDirectory() + "/decryptedEmptyText";

    // EXECUTION
    var encryptor = getEncryptor(key);
    var context = new SymmetricContextPCBC(encryptor, Padding.PKCS7, initVector);

    context.encrypt(in, encOut);
    context.decrypt(encOut, decOut);

    // ASSERTION
    assertThat(Path.of(decOut))
        .hasSameBinaryContentAs(Path.of(in));
  }

  // endregion -- ENCRYPTION/DECRYPTION CYCLE TEST: files ---

  // region --- DATA PROVIDERS ---

  Stream<Arguments> messageKeyProvider() {
    return encryptDataProvider.provideMessagesAndKeys();
  }

  Stream<Arguments> messageKeyIVProvider() {
    return encryptDataProvider.provideMessagesAndKeysAndIVs();
  }

  Stream<Arguments> messageKeyIVDeltaProvider() {
    return encryptDataProvider.provideMessagesAndKeysAndIVsAndDeltas();
  }

  Stream<Arguments> keyIVProvider() {
    return encryptDataProvider.provideKeysAndIVs().limit(1);
  }

  // endregion --- DATA PROVIDERS ---

  // region --- UTILITY ---

  protected void writeToFile(String path, byte[] arr) throws IOException {
    try (FileChannel fileChannel = FileChannel.open(Path.of(path),
        StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
      @SuppressWarnings("unused")
      int written = fileChannel.write(ByteBuffer.wrap(arr));
    }
  }

  protected byte[] readFromFile(String path) throws IOException {
    try (FileChannel fileChannel = FileChannel.open(Path.of(path), StandardOpenOption.READ)) {
      byte[] arr = new byte[(int) fileChannel.size()];
      fileChannel.read(ByteBuffer.wrap(arr));
      return arr;
    }
  }



  private static class FileDeleteVisitor extends SimpleFileVisitor<Path> {
    @Override
    public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
      Files.delete(file);
      return FileVisitResult.CONTINUE;
    }

    @Override
    public FileVisitResult postVisitDirectory(Path dir, IOException e) throws IOException {
      if (e == null) {
        Files.delete(dir);
        return FileVisitResult.CONTINUE;
      } else {
        throw e;
      }
    }
  }

  private static class FileCopyVisitor extends SimpleFileVisitor<Path> {
    private final Path source;
    private final Path target;

    public FileCopyVisitor(Path source, Path target) {
      this.source = source;
      this.target = target;
    }

    @Override
    public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
      Path targetDir = target.resolve(source.relativize(dir));
      try {
        Files.copy(dir, targetDir);
      } catch (FileAlreadyExistsException ex) {
        if (!Files.isDirectory(targetDir))
          throw ex;
      }
      return FileVisitResult.CONTINUE;
    }

    @Override
    public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
      Files.copy(file, target.resolve(source.relativize(file)));
      return FileVisitResult.CONTINUE;
    }
  }

  // endregion --- UTILITY ---

}
