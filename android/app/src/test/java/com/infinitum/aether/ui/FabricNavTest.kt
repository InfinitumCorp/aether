package com.infinitum.aether.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Layout checks for the bottom navigation. Every existing ÆTHER area must stay one tap away
 * from the bottom bar; these tests fail if a destination is dropped or unreachable.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class FabricNavTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun bottomBarKeepsEveryExistingArea() {
        assertEquals(
            listOf("Talk", "Maps", "Field", "eidetic", "Numbers", "Settings"),
            Tabs.map { it.first },
        )
    }

    @Test
    fun everyTabOpensItsDestination() {
        var current by mutableStateOf<Screen>(Screen.Home)
        rule.setContent {
            AetherTheme { FabricBottomBar(current) { current = it } }
        }
        for ((label, dest) in Tabs) {
            rule.onNodeWithTag("tab_${label.lowercase()}").performClick()
            assertEquals("tab $label", dest, current)
        }
    }

    @Test
    fun currentDestinationIsMarkedSelected() {
        rule.setContent {
            AetherTheme { FabricBottomBar(Screen.Maps) {} }
        }
        rule.onNodeWithTag("tab_maps").assertIsSelected()
    }
}
