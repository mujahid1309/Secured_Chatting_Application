package chatting.application;
/**
 *
 * @author Mujahid
 */

import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;
import java.awt.event.*;
import java.util.*;
import java.text.*;
import java.net.*;
import java.io.*;
import java.nio.ByteBuffer;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;

import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

public class Client implements ActionListener {

    JTextField text;
    static JPanel a1;
    static Box vertical = Box.createVerticalBox();
    static JFrame f = new JFrame();

    // Streams
    static DataInputStream din;
    static DataOutputStream dout;
    static ObjectInputStream ois;
    static ObjectOutputStream oos;

    // Keys
    static SecretKey aesKey;              // session key (AES)
    static PublicKey serverPublicKey;     // verify server’s signatures + wrap AES key
    static KeyPair clientSignKeyPair;     // sign our messages (RSA)

    // Constants
    static final int GCM_TAG_BITS = 128;
    static final int GCM_IV_BYTES = 12;

    Client(){
        f.setLayout(null);
        JPanel p1 =new JPanel();
        p1.setBackground(new Color(7, 94, 84));
        p1.setBounds(0, 0, 350, 60);
        p1.setLayout(null);
        f.add(p1);
        
        ImageIcon i1 = new ImageIcon(ClassLoader.getSystemResource("icons/3.png"));
        Image i2 = i1.getImage().getScaledInstance(25, 25, Image.SCALE_DEFAULT);
        ImageIcon i3 = new ImageIcon(i2);
        JLabel back = new JLabel(i3);
        back.setBounds(5, 17, 25, 25);
        p1.add(back);
        
        back.addMouseListener(new MouseAdapter(){
            public void mouseClicked(MouseEvent ae){
               f.setVisible(false);
            }
        });
       
        ImageIcon i4 = new ImageIcon(ClassLoader.getSystemResource("icons/0.png"));
        Image i5 = i4.getImage().getScaledInstance(50, 50, Image.SCALE_DEFAULT);
        ImageIcon i6 = new ImageIcon(i5);
        JLabel profile = new JLabel(i6);
        profile.setBounds(40, 10, 50, 50);
        p1.add(profile);
        
        ImageIcon i7 = new ImageIcon(ClassLoader.getSystemResource("icons/video.png"));
        Image i8 = i7.getImage().getScaledInstance(27, 27, Image.SCALE_DEFAULT);
        ImageIcon i9 = new ImageIcon(i8);
        JLabel video = new JLabel(i9);
        video.setBounds(250, 15, 27, 27);
        p1.add(video);
        
        ImageIcon i10 = new ImageIcon(ClassLoader.getSystemResource("icons/phone.png"));
        Image i11 = i10.getImage().getScaledInstance(30, 25, Image.SCALE_DEFAULT);
        ImageIcon i12 = new ImageIcon(i11);
        JLabel phone = new JLabel(i12);
        phone.setBounds(290, 16, 30, 25);
        p1.add(phone); 
        
        ImageIcon i13 = new ImageIcon(ClassLoader.getSystemResource("icons/3icon.png"));
        Image i14 = i13.getImage().getScaledInstance(10, 23, Image.SCALE_DEFAULT);
        ImageIcon i15 = new ImageIcon(i14);
        JLabel morevert = new JLabel(i15);
        morevert.setBounds(330, 16, 10, 23);
        p1.add(morevert);
        
        JLabel name = new JLabel("Mahbubur Rahman");
        name.setBounds(110, 16, 100, 18);
        name.setForeground(Color.white);
        name.setFont(new Font("SAN_SERIF",Font.BOLD, 18));
        p1.add(name);
        
        JLabel status = new JLabel("Active Now");
        status.setBounds(110, 35, 100, 18);
        status.setForeground(Color.white);
        status.setFont(new Font("SAN_SERIF",Font.BOLD, 12));
        p1.add(status);
        
        a1 = new JPanel();
        a1.setBounds(3, 62, 343, 490);
        f.add(a1);
        
        text = new JTextField();
        text.setBounds(5, 555, 225, 40);
        text.setFont(new Font("SAN_SERIF",Font.PLAIN, 16));
        f.add(text);
        
        JButton send = new JButton("Send");
        send.setBounds(230, 555, 120, 40);
        send.setFont(new Font("SAN_SERIF",Font.BOLD, 20));
        send.setForeground(Color.WHITE);
        send.setBackground(new Color(7,94,84));
        send.addActionListener(this);
        f.add(send);
        
        f.setSize(350,600);
        f.setLocation(800,50);
        f.setUndecorated(true);
        f.getContentPane().setBackground(Color.white);
        f.setVisible(true);
    }

    @Override
    public void actionPerformed(ActionEvent ae){
        try{
            String out = text.getText();
            if (out == null || out.isEmpty()) return;

            JPanel p2 = formatLabel(out);
            a1.setLayout(new BorderLayout());
            JPanel right = new JPanel(new BorderLayout());
            right.add(p2, BorderLayout.LINE_END);
            vertical.add(right);
            vertical.add(Box.createVerticalStrut(15));
            a1.add(vertical, BorderLayout.PAGE_START);

            // --- Secure send: AES-GCM + SHA512withRSA signature ---
            byte[] iv = new byte[GCM_IV_BYTES];
            SecureRandom sr = new SecureRandom();
            sr.nextBytes(iv);

            Cipher enc = Cipher.getInstance("AES/GCM/NoPadding");
            enc.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ciphertext = enc.doFinal(out.getBytes("UTF-8"));

            long ts = System.currentTimeMillis();

            byte[] signature = signWithClientKey(iv, ciphertext, ts);

            // send: ivLen(1), iv, ctLen(int), ct, ts(long), sigLen(int), sig
            dout.writeByte(GCM_IV_BYTES);
            dout.write(iv);
            dout.writeInt(ciphertext.length);
            dout.write(ciphertext);
            dout.writeLong(ts);
            dout.writeInt(signature.length);
            dout.write(signature);
            dout.flush();

            text.setText("");
            f.repaint(); f.invalidate(); f.validate();

        } catch (Exception e){
            e.printStackTrace();
        }
    }

    static byte[] longToBytes(long v) {
        return ByteBuffer.allocate(Long.BYTES).putLong(v).array();
    }

    static byte[] signWithClientKey(byte[] iv, byte[] ct, long ts) throws Exception {
        Signature sig = Signature.getInstance("SHA512withRSA");
        sig.initSign(clientSignKeyPair.getPrivate());
        sig.update(iv);
        sig.update(ct);
        sig.update(longToBytes(ts));
        return sig.sign();
    }

    static boolean verifyFromServer(byte[] iv, byte[] ct, long ts, byte[] signature) throws Exception {
        Signature sig = Signature.getInstance("SHA512withRSA");
        sig.initVerify(serverPublicKey);
        sig.update(iv);
        sig.update(ct);
        sig.update(longToBytes(ts));
        return sig.verify(signature);
    }

    public static JPanel formatLabel(String out){
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));

        JLabel output = new JLabel("<html><p style=\"width: 150px\">" + out + "</p></html>");
        output.setFont(new Font("Tahoma", Font.PLAIN, 16));
        output.setBackground(new Color(37, 211, 102));
        output.setOpaque(true);
        output.setBorder(new EmptyBorder(15, 15, 15, 50));
        panel.add(output);

        Calendar cal = Calendar.getInstance();
        SimpleDateFormat sdf = new SimpleDateFormat("HH:mm");

        JLabel time = new JLabel(sdf.format(cal.getTime()));
        panel.add(time);

        return panel;
    }

    public static void main(String[] args){
        new Client();
        try {
            Socket s = new Socket("127.0.0.1", 6002);

            // Build streams (create ObjectOutputStream first to avoid deadlocks)
            oos = new ObjectOutputStream(s.getOutputStream());
            oos.flush();
            ois = new ObjectInputStream(s.getInputStream());
            din = new DataInputStream(s.getInputStream());
            dout = new DataOutputStream(s.getOutputStream());

            // 1) Receive server public key (OAEP unwrap + verify signatures)
            Object obj = ois.readObject();
            if (!(obj instanceof PublicKey)) throw new SecurityException("No server public key");
            serverPublicKey = (PublicKey) obj;

            // TODO (recommended): pin/verify serverPublicKey fingerprint here for MITM defense

            // 2) Generate AES key (128-bit)
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(128);
            aesKey = kg.generateKey();

            // 3) Generate client's RSA signing keypair
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            clientSignKeyPair = kpg.generateKeyPair();

            // 4) Send client public signing key to server
            oos.writeObject(clientSignKeyPair.getPublic());
            oos.flush();

            // 5) Encrypt (wrap) AES key with server public key using RSA-OAEP(SHA-256) and send
            Cipher rsaOaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            rsaOaep.init(Cipher.ENCRYPT_MODE, serverPublicKey);
            byte[] encAesKey = rsaOaep.doFinal(aesKey.getEncoded());
            dout.writeInt(encAesKey.length);
            dout.write(encAesKey);
            dout.flush();

            // 6) Receive loop
            while(true){
                int ivLen = din.readByte() & 0xFF; // expect 12
                if (ivLen != GCM_IV_BYTES) throw new IOException("Bad IV length");
                byte[] iv = new byte[ivLen];
                din.readFully(iv);

                int ctLen = din.readInt();
                byte[] ct = new byte[ctLen];
                din.readFully(ct);

                long ts = din.readLong();

                int sigLen = din.readInt();
                byte[] signature = new byte[sigLen];
                din.readFully(signature);

                // verify signature from server
                boolean ok = verifyFromServer(iv, ct, ts, signature);
                if (!ok) throw new SecurityException("Invalid server signature");

                // decrypt
                Cipher dec = Cipher.getInstance("AES/GCM/NoPadding");
                dec.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
                byte[] pt = dec.doFinal(ct);
                String msg = new String(pt, "UTF-8");

                a1.setLayout(new BorderLayout());
                JPanel panel = formatLabel(msg);
                JPanel left = new JPanel(new BorderLayout());
                left.add(panel, BorderLayout.LINE_START);
                vertical.add(left);
                vertical.add(Box.createVerticalStrut(15));
                a1.add(vertical, BorderLayout.PAGE_START);
                f.validate();
            }
        } catch (Exception e){
            e.printStackTrace();
        }
    }
}
