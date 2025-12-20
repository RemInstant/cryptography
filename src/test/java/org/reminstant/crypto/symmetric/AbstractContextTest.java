package org.reminstant.crypto.symmetric;

import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;

public abstract class AbstractContextTest {

  protected static final String TEST_SOURCE_DIRECTORY = "src/test/resources/ContextTestData";

  @BeforeClass
  void initTestClass() throws IOException {
    Path testSourcePath = Path.of(TEST_SOURCE_DIRECTORY);
    Path testPath = Path.of(getTestDirectory());

    if (Files.exists(testPath)) {
      Files.walkFileTree(testPath, new FileDeleteVisitor());
    }
    Files.walkFileTree(testSourcePath, new FileCopyVisitor(testSourcePath, testPath));
  }

  @AfterClass
  void finishTestClass() throws IOException {
    Path testPath = Path.of(getTestDirectory());

    if (Files.exists(testPath)) {
      Files.walkFileTree(testPath, new FileDeleteVisitor());
    }
  }


  protected abstract String getTestDirectory();


  protected static class FileDeleteVisitor extends SimpleFileVisitor<Path> {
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

  protected static class FileCopyVisitor extends SimpleFileVisitor<Path> {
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
}
