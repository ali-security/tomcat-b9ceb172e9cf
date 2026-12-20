/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.coyote.Adapter;
import org.apache.coyote.Request;
import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;
import org.apache.tomcat.util.http.MimeHeaders;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for the counting of active (remote) HTTP/2 streams (CVE-2024-34750).
 * <p>
 * Every path that sends the end of stream must remove the stream from the count
 * of active streams. If it does not, the count never returns to zero, the keep
 * alive timeout is never applied to the connection (an infinite timeout is used
 * instead) and the connection is never closed.
 */
public class TestHttp2ActiveStreamCount extends Http2TestBase {

    private static final AtomicReference<Http2UpgradeHandler> HANDLER = new AtomicReference<>();


    /*
     * A response with trailer fields sends the end of stream on the trailer
     * HEADERS frame (writeHeaders), not on a DATA frame.
     */
    @Test
    public void testTrailerHeadersRemoveStreamFromActiveCount() throws Exception {
        startWithTesterHttp2();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3, "/trailers");
        writeFrame(frameHeader, headersPayload);

        // Headers, body, trailer headers
        parser.readFrame();
        parser.readFrame();
        parser.readFrame();
        Assert.assertTrue(output.getTrace(), output.getTrace().endsWith(
                "3-Header-[x-trailer]-[done]\n3-HeadersEnd\n3-EndOfStream\n"));

        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    /*
     * A response with a body sends the end of stream on the last DATA frame
     * (writeBody).
     */
    @Test
    public void testBodyResponseRemovesStreamFromActiveCount() throws Exception {
        startWithTesterHttp2();

        sendSimpleGetRequest(3);
        readSimpleGetResponse();
        Assert.assertTrue(output.getTrace(), output.getTrace().contains("3-EndOfStream\n"));

        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    /*
     * In 9.0.69 a PRIORITY frame for an idle stream creates the Stream (see
     * reprioritise()). The HEADERS frame that follows must still count it as
     * active, else the end of the response takes the count below zero.
     */
    @Test
    public void testStreamCreatedByPriorityFrameIsCounted() throws Exception {
        startWithTesterHttp2();

        sendPriority(3, 0, 15);
        sendSimpleGetRequest(3);
        readSimpleGetResponse();
        Assert.assertTrue(output.getTrace(), output.getTrace().contains("3-EndOfStream\n"));

        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    @Test
    public void testStreamNotRemovedFromActiveCountIfNeverAdded() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());
    }


    @Test
    public void testSentEndOfStreamRemovesStreamFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        stream.receivedStartOfHeaders(false);
        stream.incrementActiveRemoteStreamCount();
        stream.incrementActiveRemoteStreamCount();
        Assert.assertEquals("Stream added to the active stream count more than once",
                1, handler.activeRemoteStreamCount.get());
        stream.receivedEndOfStream();
        Assert.assertTrue(stream.isActive());

        handler.sentEndOfStream(stream);
        Assert.assertFalse(stream.isActive());
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());

        handler.sentEndOfStream(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream reset by the client while still active is removed from the
     * count by the reset. The later end of the response must not remove it a
     * second time.
     */
    @Test
    public void testStreamRemovedFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        stream.receivedStartOfHeaders(false);
        stream.incrementActiveRemoteStreamCount();
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());
        stream.receivedEndOfStream();
        Assert.assertTrue(stream.isActive());

        // As Http2UpgradeHandler.reset() does for an active stream
        stream.receiveReset(Http2Error.CANCEL.getCode());
        Assert.assertFalse(stream.isActive());
        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());

        handler.sentEndOfStream(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());

        handler.decrementActiveRemoteStreamCount(stream);
        handler.sentEndOfStream(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    @Test
    public void testStreamAddedToActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        stream.incrementActiveRemoteStreamCount();
        stream.incrementActiveRemoteStreamCount();
        stream.incrementActiveRemoteStreamCount();
        Assert.assertEquals("Stream added to the active stream count more than once",
                1, handler.activeRemoteStreamCount.get());

        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream the server resets because its request headers exceed the limits
     * was already counted when its HEADERS frame started, so the reset must
     * remove it from the count.
     */
    @Test
    public void testStreamResetByServerReturnsActiveStreamCountToZero() throws Exception {
        startWebApplicationWithTesterHttp2(10);

        sendGetRequestWithCustomHeaders(3, 20, 32);

        parser.readFrame();
        Assert.assertEquals("3-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n",
                output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(HANDLER.get(), 0);

        // The connection is still usable
        sendSimpleGetRequest(5);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(5), output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    /*
     * A stream reset by the client while its response is still being written is
     * removed from the count by the reset. The end of the aborted response must
     * not take the count below zero.
     */
    @Test
    public void testClientResetWhileActiveReturnsActiveStreamCountToZero() throws Exception {
        startWebApplicationWithTesterHttp2(-1);

        // Larger than the connection flow control window, so the server is
        // still writing it when the reset arrives
        sendLargeGetRequest(3);
        parser.readFrame();
        output.clearTrace();
        awaitActiveStreamCount(HANDLER.get(), 1);

        sendRst(3, Http2Error.CANCEL.getCode());

        awaitActiveStreamCount(HANDLER.get(), 0);

        // Let the server finish the reset stream: the count must stay at zero
        Thread.sleep(1000);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, HANDLER.get().activeRemoteStreamCount.get());
    }


    /*
     * As startWithTesterHttp2() but with Http2TestBase's web application, for
     * its /large servlet. maxHeaderCount is applied when not negative.
     */
    private void startWebApplicationWithTesterHttp2(int maxHeaderCount) throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        Assert.assertTrue(connector.setProperty("useAsyncIO", Boolean.toString(useAsyncIO)));
        http2Protocol = new TesterHttp2Protocol();
        http2Protocol.setReadTimeout(10000);
        http2Protocol.setWriteTimeout(10000);
        http2Protocol.setKeepAliveTimeout(25000);
        http2Protocol.setStreamReadTimeout(5000);
        http2Protocol.setStreamWriteTimeout(5000);
        http2Protocol.setMaxConcurrentStreams(200);
        if (maxHeaderCount >= 0) {
            http2Protocol.setMaxHeaderCount(maxHeaderCount);
        }
        connector.addUpgradeProtocol(http2Protocol);
        configureAndStartWebApplication();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();
        output.clearTrace();

        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    private void sendGetRequestWithCustomHeaders(int streamId, int headerCount, int headerSize)
            throws Exception {
        StringBuilder headerValue = new StringBuilder(headerSize);
        for (int i = 0; i < headerSize; i++) {
            headerValue.append('a');
        }
        String v = headerValue.toString();

        MimeHeaders headers = new MimeHeaders();
        headers.addValue(":method").setString("GET");
        headers.addValue(":scheme").setString("http");
        headers.addValue(":path").setString("/simple");
        headers.addValue(":authority").setString("localhost:" + getPort());
        for (int i = 0; i < headerCount; i++) {
            headers.addValue("x-tomcattest" + i).setString(v);
        }

        ByteBuffer headersPayload = ByteBuffer.allocate(8 * 1024);
        HpackEncoder.State state = hpackEncoder.encode(headers, headersPayload);
        Assert.assertEquals(HpackEncoder.State.COMPLETE, state);
        headersPayload.flip();

        byte[] frameHeader = new byte[9];
        ByteUtil.setThreeBytes(frameHeader, 0, headersPayload.limit());
        frameHeader[3] = FrameType.HEADERS.getIdByte();
        // End of headers (0x04) and end of stream (0x01)
        frameHeader[4] = 0x05;
        ByteUtil.set31Bits(frameHeader, 5, streamId);

        writeFrame(frameHeader, headersPayload);
    }

    private void startWithTesterHttp2() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        Assert.assertTrue(connector.setProperty("useAsyncIO", Boolean.toString(useAsyncIO)));
        http2Protocol = new TesterHttp2Protocol();
        http2Protocol.setReadTimeout(10000);
        http2Protocol.setWriteTimeout(10000);
        http2Protocol.setKeepAliveTimeout(25000);
        http2Protocol.setStreamReadTimeout(5000);
        http2Protocol.setStreamWriteTimeout(5000);
        http2Protocol.setMaxConcurrentStreams(200);
        connector.addUpgradeProtocol(http2Protocol);

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "trailers", new TrailerServlet());
        ctxt.addServletMappingDecoded("/trailers", "trailers");
        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();
        output.clearTrace();

        // The upgrade request (stream 1) has completed
        awaitActiveStreamCount(HANDLER.get(), 0);
    }


    /*
     * The count is updated on the thread writing the response, which is not the
     * thread running the test, so allow some time for it to be reached.
     */
    private static void awaitActiveStreamCount(Http2UpgradeHandler handler, int expected)
            throws InterruptedException {
        int count = handler.activeRemoteStreamCount.get();
        long endTime = System.currentTimeMillis() + 10000;
        while (count != expected && System.currentTimeMillis() < endTime) {
            Thread.sleep(20);
            count = handler.activeRemoteStreamCount.get();
        }
        Assert.assertEquals("Unexpected count of active streams", expected, count);
    }


    private static class TrailerServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setTrailerFields(() -> Collections.singletonMap("x-trailer", "done"));
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }


    private static class TesterHttp2Protocol extends Http2Protocol {

        @Override
        public String getHttpUpgradeName(boolean isSSLEnabled) {
            return "h2c";
        }

        @Override
        public InternalHttpUpgradeHandler getInternalUpgradeHandler(SocketWrapperBase<?> socketWrapper,
                Adapter adapter, Request coyoteRequest) {
            Http2UpgradeHandler handler = (Http2UpgradeHandler) super.getInternalUpgradeHandler(
                    socketWrapper, adapter, coyoteRequest);
            HANDLER.set(handler);
            return handler;
        }
    }
}
