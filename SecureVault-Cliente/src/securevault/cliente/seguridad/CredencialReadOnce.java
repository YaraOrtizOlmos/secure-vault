package securevault.cliente.seguridad;

import java.util.Arrays;

/**
 *
 * @author sebas
 */
public class CredencialReadOnce implements AutoCloseable {

    private char[] caracteres;
    private byte[] bytes;
    private boolean consumida;

    public CredencialReadOnce(char[] caracteres) {
        // Se clona el arreglo para evitar referencias externas sin limpiar
        this.caracteres = (caracteres != null) ? caracteres.clone() : null;
        this.consumida = false;
    }

    public CredencialReadOnce(byte[] bytes) {
        this.bytes = (bytes != null) ? bytes.clone() : null;
        this.consumida = false;
    }

    public char[] consumirCaracteres() {
        if (consumida || caracteres == null) {
            throw new IllegalStateException("La credencial ya fue consumida "
                    + "o no contiene caracteres.");
        }
        consumida = true;
        char[] resultado = caracteres.clone();
        limpiar();
        return resultado;
    }

    public byte[] consumirBytes() {
        if (consumida || bytes == null) {
            throw new IllegalStateException("La credencial ya fue consumida "
                    + "o no contiene bytes.");
        }
        consumida = true;
        byte[] resultado = bytes.clone();
        limpiar();
        return resultado;
    }

    public void limpiar() {
        if (caracteres != null) {
            Arrays.fill(caracteres, '\0');
            caracteres = null;
        }
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
            bytes = null;
        }
        consumida = true;
    }

    @Override
    public void close() {
        limpiar();
    }
}