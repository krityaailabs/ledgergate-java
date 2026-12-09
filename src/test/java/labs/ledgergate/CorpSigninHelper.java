package labs.ledgergate;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

/**
 * The lab s07 sign-in helper, labs/s07/CorpSignin.java, is a single-file program you run with "java". The tests
 * compile it with the JDK's own compiler and call its methods, so they test exactly the file you edit.
 */
final class CorpSigninHelper {

    private static Class<?> type;

    private CorpSigninHelper() {
    }

    static synchronized Class<?> type() throws Exception {
        if (type == null) {
            Path out = Files.createTempDirectory("lab-s07-corpsignin");
            JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
            if (javac == null || javac.run(null, null, null, "-d", out.toString(), "labs/s07/CorpSignin.java") != 0) {
                throw new IllegalStateException("labs/s07/CorpSignin.java does not compile (or no JDK compiler)");
            }
            type = new URLClassLoader(new URL[] {out.toUri().toURL()}, CorpSigninHelper.class.getClassLoader())
                    .loadClass("CorpSignin");
        }
        return type;
    }

    /** A static method of CorpSignin, called with the given argument types and values. */
    static Object call(String name, Class<?>[] types, Object... args) throws Exception {
        Method method = type().getDeclaredMethod(name, types);
        method.setAccessible(true);
        try {
            return method.invoke(null, args);
        }
        catch (InvocationTargetException e) {
            throw (e.getCause() instanceof Exception cause) ? cause : e;
        }
    }

    /** A static field of CorpSignin. */
    static Object field(String name) throws Exception {
        Field field = type().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(null);
    }
}
